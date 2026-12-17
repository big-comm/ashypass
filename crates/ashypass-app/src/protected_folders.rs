//! Protected folders on this computer (`ashypass_core::protected_folder`):
//! the state each one is in, the work that opens, locks, protects and
//! unprotects them off the main loop, and the rules that tie them to the
//! vault. Folders marked to open with Ashy Pass open when the vault unlocks;
//! every open folder locks when the vault locks or Ashy Pass quits, and a
//! folder still in use is tried again until it locks or the vault opens.

use crate::state::SharedState;
use crate::tr;
use ashypass_core::db::vault::ProtectedFolderRecord;
use ashypass_core::protected_folder::{self, FolderSecrets, Placeholder, Progress};
use gtk::glib;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// How often a folder that refused to lock, with the vault locked, is tried
/// again.
const RETRY_LOCK_SECONDS: u32 = 5;
/// How often a worker's progress is read while it runs.
const PROGRESS_POLL_MS: u64 = 100;

/// What a folder is doing, as the page shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FolderState {
    Locked,
    Open,
    /// Files are being moved in or out.
    Working(Progress),
    /// A lock was refused: these programs keep files open.
    InUse(Vec<String>),
    /// The last action failed, in words for the person.
    Failed(String),
}

/// What the file manager asks of a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderRequest {
    Protect,
    Open,
    Lock,
}

impl FolderRequest {
    pub const ALL: [Self; 3] = [Self::Protect, Self::Open, Self::Lock];

    /// The application action and command-line option that carry it.
    pub fn action_name(self) -> &'static str {
        match self {
            Self::Protect => "protect-folder",
            Self::Open => "open-folder",
            Self::Lock => "lock-folder",
        }
    }
}

/// One folder with its state.
pub struct FolderView {
    pub record: ProtectedFolderRecord,
    pub state: FolderState,
}

type ProgressNotify = Box<dyn Fn(i64, Progress)>;

pub struct ProtectedFolders {
    state: SharedState,
    /// States that a probe of the mount table cannot tell: work in
    /// progress, a refused lock, a failure.
    overrides: RefCell<HashMap<i64, FolderState>>,
    retry: RefCell<Option<glib::SourceId>>,
    on_change: RefCell<Option<Box<dyn Fn()>>>,
    /// Files moved so far by work already shown: the list keeps its rows.
    on_progress: RefCell<Option<ProgressNotify>>,
    vault_open: Cell<bool>,
}

/// The file left in a locked folder, named once when it is protected.
fn placeholder_name() -> &'static str {
    tr!("Locked folder - open it with Ashy Pass.txt")
}

/// The name `record` was protected with. A folder protected before the name
/// was kept takes the current translation, the one it was given then unless
/// the language changed since.
fn placeholder_name_of(record: &ProtectedFolderRecord) -> String {
    match &record.placeholder_name {
        Some(name) => name.clone(),
        None => placeholder_name().to_owned(),
    }
}

fn placeholder_text() -> &'static str {
    tr!("This folder is protected by Ashy Pass. Its files are encrypted in the hidden folder next to it. Unlock Ashy Pass, or right-click the folder and choose Open with Ashy Pass, to see them.")
}

fn with_placeholder<T>(file_name: &str, work: impl FnOnce(&Placeholder<'_>) -> T) -> T {
    work(&Placeholder {
        file_name,
        text: placeholder_text(),
    })
}

impl ProtectedFolders {
    pub fn new(state: SharedState) -> Rc<Self> {
        Rc::new(Self {
            state,
            overrides: RefCell::default(),
            retry: RefCell::new(None),
            on_change: RefCell::new(None),
            on_progress: RefCell::new(None),
            vault_open: Cell::new(false),
        })
    }

    /// Called whenever a folder's state may have changed.
    pub fn set_on_change(&self, notify: Box<dyn Fn()>) {
        *self.on_change.borrow_mut() = Some(notify);
    }

    pub fn set_on_progress(&self, notify: ProgressNotify) {
        *self.on_progress.borrow_mut() = Some(notify);
    }

    fn changed(&self) {
        if let Some(notify) = self.on_change.borrow().as_ref() {
            notify();
        }
    }

    fn set_state(&self, id: i64, state: Option<FolderState>) {
        match state {
            Some(state) => self.overrides.borrow_mut().insert(id, state),
            None => self.overrides.borrow_mut().remove(&id),
        };
        self.changed();
    }

    /// Every folder the vault knows, with its state. Paths are not secret:
    /// they are listed while the vault is locked too.
    pub fn folders(&self) -> Vec<FolderView> {
        let records = match self.state.vault.borrow().protected_folders() {
            Ok(records) => records,
            Err(error) => {
                log::warn!("could not list protected folders: {error}");
                return Vec::new();
            }
        };
        let overrides = self.overrides.borrow();
        records
            .into_iter()
            .map(|record| {
                let state = overrides.get(&record.id).cloned().unwrap_or_else(|| {
                    match protected_folder::is_open(&record.mount) {
                        Ok(true) => FolderState::Open,
                        Ok(false) => FolderState::Locked,
                        Err(error) => FolderState::Failed(crate::ui::errors::describe(&error)),
                    }
                });
                FolderView { record, state }
            })
            .collect()
    }

    pub fn find(&self, mount: &Path) -> Option<ProtectedFolderRecord> {
        self.folders()
            .into_iter()
            .map(|folder| folder.record)
            .find(|record| record.mount == mount)
    }

    fn secrets(&self, id: i64) -> Option<FolderSecrets> {
        match self.state.vault.borrow().protected_folder_secrets(id) {
            Ok(secrets) => Some(secrets),
            Err(error) => {
                self.set_state(
                    id,
                    Some(FolderState::Failed(crate::ui::errors::describe(&error))),
                );
                None
            }
        }
    }

    pub fn open(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        let Some(secrets) = self.secrets(record.id) else {
            return;
        };
        let (id, cipher, mount) = (record.id, record.cipher.clone(), record.mount.clone());
        let name = placeholder_name_of(record);
        self.run(id, move |progress| {
            with_placeholder(&name, |placeholder| {
                protected_folder::open(&cipher, &mount, &secrets, placeholder, progress)
            })
        });
    }

    pub fn lock(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        self.lock_then(record, |_| {});
    }

    /// Lock the folder, then call `after` with whether it worked.
    pub fn lock_then(
        self: &Rc<Self>,
        record: &ProtectedFolderRecord,
        after: impl FnOnce(bool) + 'static,
    ) {
        let mount = record.mount.clone();
        self.run_then(record.id, move |_| protected_folder::lock(&mount), after);
    }

    pub fn lock_all(self: &Rc<Self>) {
        for folder in self.folders() {
            match folder.state {
                FolderState::Open | FolderState::InUse(_) => self.lock(&folder.record),
                // Unmounted by a restart, it may still be writable: no worker,
                // a chmod is all it takes.
                FolderState::Locked => {
                    if let Err(error) = protected_folder::lock(&folder.record.mount) {
                        log::warn!("{} stays writable: {error}", folder.record.mount.display());
                    }
                }
                FolderState::Working(_) | FolderState::Failed(_) => {}
            }
        }
    }

    pub fn set_opens_with_vault(&self, id: i64, open: bool) {
        let result = self
            .state
            .vault
            .borrow()
            .set_protected_folder_opens_with_vault(id, open);
        if let Err(error) = result {
            self.set_state(
                id,
                Some(FolderState::Failed(crate::ui::errors::describe(&error))),
            );
            return;
        }
        self.changed();
    }

    /// The recovery key of the folder `id`, for the person to keep.
    pub fn recovery_key(&self, id: i64) -> Option<zeroize::Zeroizing<String>> {
        self.secrets(id)
            .map(|secrets| zeroize::Zeroizing::new(secrets.master_key.clone()))
    }

    /// Encrypt the folder `mount`. The secrets are saved in the vault before
    /// any file moves, so an interruption can always be finished. `failed`
    /// gets the reason when the folder could not be prepared.
    pub fn protect(
        self: &Rc<Self>,
        mount: PathBuf,
        open_with_vault: bool,
        failed: Box<dyn FnOnce(String)>,
    ) {
        let this = self.clone();
        crate::ui::settings_dialog::run_background(
            move || protected_folder::prepare(&mount),
            move |prepared| {
                let name = placeholder_name();
                let saved = prepared.and_then(|prepared| {
                    let added = this.state.vault.borrow().add_protected_folder(
                        &prepared.mount,
                        &prepared.cipher,
                        &prepared.secrets,
                        name,
                        open_with_vault,
                    );
                    match added {
                        Ok(id) => Ok((id, prepared)),
                        Err(error) => {
                            let cipher = prepared.cipher.clone();
                            if let Err(discard) = prepared.discard() {
                                log::warn!("{} stays behind: {discard}", cipher.display());
                            }
                            Err(error)
                        }
                    }
                });
                match saved {
                    Ok((id, prepared)) => {
                        this.run(id, move |progress| {
                            with_placeholder(name, |placeholder| {
                                protected_folder::finish_protecting(
                                    &prepared,
                                    placeholder,
                                    progress,
                                )
                            })
                        });
                    }
                    Err(error) => failed(crate::ui::errors::describe(&error)),
                }
            },
        );
    }

    /// Decrypt the folder back into place and forget it.
    pub fn remove_protection(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        let Some(secrets) = self.secrets(record.id) else {
            return;
        };
        let (id, cipher, mount) = (record.id, record.cipher.clone(), record.mount.clone());
        let name = placeholder_name_of(record);
        let this = self.clone();
        self.run_then(
            id,
            move |progress| {
                with_placeholder(&name, |placeholder| {
                    protected_folder::remove_protection(
                        &cipher,
                        &mount,
                        &secrets,
                        placeholder,
                        progress,
                    )
                })
            },
            move |ok| {
                if ok {
                    this.forget(id);
                }
            },
        );
    }

    /// Forget a folder whose encrypted files are gone, leaving what is in it
    /// as an ordinary folder.
    pub fn forget_lost(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        let (id, cipher, mount) = (record.id, record.cipher.clone(), record.mount.clone());
        let name = placeholder_name_of(record);
        let this = self.clone();
        self.run_then(
            id,
            move |_| {
                with_placeholder(&name, |placeholder| {
                    protected_folder::release_lost(&cipher, &mount, placeholder)
                })
            },
            move |ok| {
                if ok {
                    this.forget(id);
                }
            },
        );
    }

    fn forget(&self, id: i64) {
        if let Err(error) = self.state.vault.borrow().remove_protected_folder(id) {
            log::warn!("could not forget protected folder {id}: {error}");
        }
        self.set_state(id, None);
    }

    fn run<F>(self: &Rc<Self>, id: i64, work: F)
    where
        F: FnOnce(&mut dyn FnMut(Progress)) -> ashypass_core::Result<()> + Send + 'static,
    {
        self.run_then(id, work, |_| {});
    }

    /// Run `work` on a worker, showing its progress on the folder `id`,
    /// then `after` with whether it succeeded.
    fn run_then<F, A>(self: &Rc<Self>, id: i64, work: F, after: A)
    where
        F: FnOnce(&mut dyn FnMut(Progress)) -> ashypass_core::Result<()> + Send + 'static,
        A: FnOnce(bool) + 'static,
    {
        if matches!(
            self.overrides.borrow().get(&id),
            Some(FolderState::Working(_))
        ) {
            return;
        }
        self.set_state(
            id,
            Some(FolderState::Working(Progress { done: 0, total: 0 })),
        );
        let (progress_tx, progress_rx) = std::sync::mpsc::channel::<Progress>();
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let result = work(&mut |progress| {
                let _ = progress_tx.send(progress);
            });
            let _ = done_tx.send(result);
        });
        let this = self.clone();
        let after = RefCell::new(Some(after));
        glib::timeout_add_local(
            std::time::Duration::from_millis(PROGRESS_POLL_MS),
            move || {
                if let Some(progress) = progress_rx.try_iter().last() {
                    this.overrides
                        .borrow_mut()
                        .insert(id, FolderState::Working(progress));
                    if let Some(notify) = this.on_progress.borrow().as_ref() {
                        notify(id, progress);
                    }
                }
                let result = match done_rx.try_recv() {
                    Ok(result) => result,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        return glib::ControlFlow::Continue;
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => Err(
                        ashypass_core::Error::Other("the worker stopped without a result".into()),
                    ),
                };
                let ok = result.is_ok();
                this.set_state(id, this.state_after(result));
                if let Some(after) = after.borrow_mut().take() {
                    after(ok);
                }
                this.lock_if_vault_locked(id);
                glib::ControlFlow::Break
            },
        );
    }

    /// The vault locked while work on the folder `id` ran: an opening, or a
    /// protection, that finished after the vault's lock leaves the folder
    /// open, so lock it now.
    fn lock_if_vault_locked(self: &Rc<Self>, id: i64) {
        if self.vault_open.get() {
            return;
        }
        let folder = self.folders().into_iter().find(|f| f.record.id == id);
        if let Some(folder) = folder.filter(|f| f.state == FolderState::Open) {
            self.lock(&folder.record);
        }
    }

    fn state_after(self: &Rc<Self>, result: ashypass_core::Result<()>) -> Option<FolderState> {
        match result {
            Ok(()) => None,
            Err(ashypass_core::Error::FolderInUse { programs }) => {
                if !self.vault_open.get() {
                    self.schedule_retry();
                }
                Some(FolderState::InUse(programs))
            }
            Err(error) => Some(FolderState::Failed(crate::ui::errors::describe(&error))),
        }
    }

    pub fn on_vault_unlocked(self: &Rc<Self>) {
        self.vault_open.set(true);
        self.cancel_retry();
        self.forget_finished_states();
        for folder in self.folders() {
            if folder.record.open_with_vault && folder.state == FolderState::Locked {
                self.open(&folder.record);
            }
        }
        self.changed();
    }

    pub fn on_vault_locked(self: &Rc<Self>) {
        self.vault_open.set(false);
        self.forget_finished_states();
        self.lock_all();
    }

    /// Drop every state but work still running, which reports when it ends.
    fn forget_finished_states(&self) {
        self.overrides
            .borrow_mut()
            .retain(|_, state| matches!(state, FolderState::Working(_)));
    }

    fn schedule_retry(self: &Rc<Self>) {
        if self.retry.borrow().is_some() {
            return;
        }
        let weak = Rc::downgrade(self);
        let id = glib::timeout_add_seconds_local(RETRY_LOCK_SECONDS, move || {
            let Some(this) = weak.upgrade() else {
                return glib::ControlFlow::Break;
            };
            this.retry.borrow_mut().take();
            for folder in this.folders() {
                let FolderState::InUse(named) = folder.state else {
                    continue;
                };
                let mount = folder.record.mount.clone();
                this.run(
                    folder.record.id,
                    move |_| match protected_folder::retry_lock(&mount) {
                        Err(ashypass_core::Error::FolderInUse { .. }) => {
                            Err(ashypass_core::Error::FolderInUse { programs: named })
                        }
                        other => other,
                    },
                );
            }
            glib::ControlFlow::Break
        });
        *self.retry.borrow_mut() = Some(id);
    }

    fn cancel_retry(&self) {
        if let Some(id) = self.retry.borrow_mut().take() {
            big_gtk_kit::source::remove(id);
        }
    }

    /// Before quitting: lock every open folder off the main loop, then call
    /// `done` with those still open. A failed state does not count: a folder
    /// whose lock failed for another reason is still open too. Work moving
    /// files is left to stop with the process.
    pub fn lock_for_quit(self: &Rc<Self>, done: impl FnOnce(Vec<FolderView>) + 'static) {
        let mounts: Vec<(i64, PathBuf)> = self
            .still_open()
            .into_iter()
            .map(|f| (f.record.id, f.record.mount))
            .collect();
        let this = self.clone();
        crate::ui::settings_dialog::run_background(
            move || {
                mounts
                    .into_iter()
                    .map(|(id, mount)| (id, protected_folder::lock(&mount)))
                    .collect::<Vec<_>>()
            },
            move |results| {
                for (id, result) in results {
                    let state = this.state_after(result);
                    this.set_state(id, state);
                }
                done(this.still_open());
            },
        );
    }

    fn still_open(&self) -> Vec<FolderView> {
        self.folders()
            .into_iter()
            .filter(|f| !matches!(f.state, FolderState::Working(_)))
            // An unreadable mount table counts as open, so quitting asks.
            .filter(|f| protected_folder::is_open(&f.record.mount).unwrap_or(true))
            .collect()
    }

    /// Lock what can be locked as Ashy Pass quits. Work still moving files is
    /// left to stop with the process: a move survives an interruption.
    pub fn lock_all_now(&self) {
        for folder in self.folders() {
            if matches!(folder.state, FolderState::Working(_)) {
                continue;
            }
            if let Err(error) = protected_folder::lock(&folder.record.mount) {
                log::warn!("{} stays open: {error}", folder.record.mount.display());
            }
        }
    }
}
