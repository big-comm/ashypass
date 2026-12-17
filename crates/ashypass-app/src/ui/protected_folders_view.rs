//! "Protected folders": the folders whose files stay encrypted on the disk,
//! each with its state and the actions that apply to it.

use crate::protected_folders::{FolderRequest, FolderState, FolderView, ProtectedFolders};
use crate::session::SessionManager;
use crate::state::SharedState;
use crate::ui::widgets::{explanation_group, page_content, page_heading, Chrome, EmptyState};
use crate::{tr, trn};
use adw::prelude::*;
use ashypass_core::db::vault::ProtectedFolderRecord;
use gtk::{gio, glib};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;

pub struct ProtectedFoldersView {
    pub root: adw::ToolbarView,
    inner: Rc<Inner>,
}

struct Inner {
    state: SharedState,
    folders: Rc<ProtectedFolders>,
    list_group: adw::PreferencesGroup,
    rows: RefCell<Vec<(ProtectedFolderRecord, adw::ActionRow)>>,
    lock_all: gtk::Button,
    stack: gtk::Stack,
}

type RecordAction = fn(&Rc<Inner>, &ProtectedFolderRecord);

/// The path with the home folder written as `~`.
fn display_path(path: &Path) -> String {
    match path.strip_prefix(glib::home_dir()) {
        Ok(inside) => format!("~/{}", inside.display()),
        Err(_) => path.display().to_string(),
    }
}

pub(crate) fn folder_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl ProtectedFoldersView {
    pub fn new(state: SharedState, folders: Rc<ProtectedFolders>, chrome: &Chrome) -> Self {
        let lock_all = gtk::Button::builder()
            .label(tr!("Lock all"))
            .valign(gtk::Align::Center)
            .build();
        lock_all.add_css_class("flat");
        let list_group = adw::PreferencesGroup::builder()
            .title(tr!("Folders"))
            .header_suffix(&lock_all)
            .build();
        let protect = gtk::Button::with_label(tr!("Protect a folder…"));
        let empty = empty_page();
        let empty_protect = empty.add_action(tr!("Protect a folder…"), true);

        let stack = gtk::Stack::builder().vhomogeneous(false).build();
        stack.add_named(&list_page(&protect, &list_group), Some("list"));
        stack.add_named(&empty.root, Some("empty"));
        let root = adw::ToolbarView::new();
        root.add_top_bar(&chrome.header(None));
        root.set_content(Some(&stack));

        let inner = Rc::new(Inner {
            state,
            folders,
            list_group,
            rows: RefCell::default(),
            lock_all,
            stack,
        });
        inner.connect(&[&protect, &empty_protect]);
        Self { root, inner }
    }

    pub fn refresh(&self) {
        self.inner.refresh();
    }

    /// Carry out what the file manager asked for `path`. Needs the vault
    /// unlocked, except to lock.
    pub fn request(&self, request: FolderRequest, path: PathBuf) {
        let inner = &self.inner;
        let name = folder_name(&path);
        match (request, inner.folders.find(&path)) {
            (FolderRequest::Protect, None) => inner.confirm_protect(path),
            (FolderRequest::Protect, Some(_)) => inner.show_message(
                &tr!("“{name}” is protected already").replace("{name}", &name),
                tr!("Open or lock it from this page or from the file manager."),
            ),
            (FolderRequest::Open, Some(record)) => inner.folders.open(&record),
            (FolderRequest::Lock, Some(record)) if !inner.state.vault.borrow().is_unlocked() => {
                inner.lock_reporting_failure(&record);
            }
            (FolderRequest::Lock, Some(record)) => inner.folders.lock(&record),
            (FolderRequest::Open | FolderRequest::Lock, None) => inner.show_message(
                &tr!("“{name}” is not protected").replace("{name}", &name),
                tr!("Only folders protected by Ashy Pass open and lock with it. Right-click it and choose Protect with Ashy Pass to protect it."),
            ),
        }
    }
}

impl Inner {
    fn connect(self: &Rc<Self>, protect_buttons: &[&gtk::Button]) {
        for button in protect_buttons {
            let weak = Rc::downgrade(self);
            button.connect_clicked(move |button| {
                if let Some(inner) = weak.upgrade() {
                    inner.choose_folder(button);
                }
            });
        }
        let weak = Rc::downgrade(self);
        self.lock_all.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.folders.lock_all();
            }
        });
        let weak = Rc::downgrade(self);
        self.folders.set_on_change(Box::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.refresh();
            }
        }));
        let weak = Rc::downgrade(self);
        self.folders.set_on_progress(Box::new(move |id, progress| {
            if let Some(inner) = weak.upgrade() {
                inner.show_progress(id, progress);
            }
        }));
    }

    fn refresh(self: &Rc<Self>) {
        for (_, row) in self.rows.take() {
            self.list_group.remove(&row);
        }
        let folders = self.folders.folders();
        if folders.is_empty() {
            self.stack.set_visible_child_name("empty");
            return;
        }
        self.stack.set_visible_child_name("list");
        self.lock_all.set_visible(
            folders
                .iter()
                .any(|f| matches!(f.state, FolderState::Open | FolderState::InUse(_))),
        );
        let mut rows = self.rows.borrow_mut();
        for folder in &folders {
            let row = self.folder_row(folder);
            self.list_group.add(&row);
            rows.push((folder.record.clone(), row));
        }
    }

    /// Only the moving folder's subtitle changes: rebuilding the list would
    /// close an open menu and drop the keyboard focus at every step.
    fn show_progress(&self, id: i64, progress: ashypass_core::protected_folder::Progress) {
        let rows = self.rows.borrow();
        if let Some((record, row)) = rows.iter().find(|(record, _)| record.id == id) {
            row.set_subtitle(&row_subtitle(record, &FolderState::Working(progress)));
        }
    }

    fn folder_row(self: &Rc<Self>, folder: &FolderView) -> adw::ActionRow {
        let record = &folder.record;
        let row = adw::ActionRow::builder()
            .title(folder_name(&record.mount))
            .subtitle(row_subtitle(record, &folder.state))
            .subtitle_lines(3)
            .use_markup(false)
            .build();
        row.add_prefix(&state_icon(&folder.state));
        row.add_suffix(&self.primary_action(folder));
        row.add_suffix(&self.folder_menu(folder));
        row
    }

    /// Open, Lock or Try again; a spinner while files move.
    fn primary_action(self: &Rc<Self>, folder: &FolderView) -> gtk::Widget {
        let label = match &folder.state {
            FolderState::Working(_) => {
                let spinner = adw::Spinner::new();
                spinner.set_valign(gtk::Align::Center);
                return spinner.upcast();
            }
            FolderState::Open => tr!("Lock"),
            FolderState::InUse(_) => tr!("Try again"),
            FolderState::Locked | FolderState::Failed(_) => tr!("Open"),
        };
        let button = gtk::Button::builder()
            .label(label)
            .valign(gtk::Align::Center)
            .build();
        let opens = matches!(folder.state, FolderState::Locked | FolderState::Failed(_));
        let record = folder.record.clone();
        let weak = Rc::downgrade(self);
        button.connect_clicked(move |_| {
            let Some(inner) = weak.upgrade() else { return };
            if opens {
                inner.folders.open(&record);
            } else {
                inner.folders.lock(&record);
            }
        });
        button.upcast()
    }

    fn folder_menu(self: &Rc<Self>, folder: &FolderView) -> gtk::MenuButton {
        let menu = gio::Menu::new();
        if folder.state == FolderState::Open {
            menu.append(Some(tr!("Show in file manager")), Some("folder.show"));
        }
        menu.append(
            Some(tr!("Open when Ashy Pass unlocks")),
            Some("folder.with-vault"),
        );
        menu.append(Some(tr!("Recovery key…")), Some("folder.recovery"));
        menu.append(Some(tr!("Remove protection…")), Some("folder.remove"));
        let button = gtk::MenuButton::builder()
            .icon_name("view-more-symbolic")
            .menu_model(&menu)
            .valign(gtk::Align::Center)
            .tooltip_text(tr!("More"))
            .build();
        button.add_css_class("flat");
        button.insert_action_group("folder", Some(&self.folder_actions(folder)));
        button
    }

    fn folder_actions(self: &Rc<Self>, folder: &FolderView) -> gio::SimpleActionGroup {
        let record = &folder.record;
        let actions = gio::SimpleActionGroup::new();
        let with_vault = gio::SimpleAction::new_stateful(
            "with-vault",
            None,
            &record.open_with_vault.to_variant(),
        );
        let (id, weak) = (record.id, Rc::downgrade(self));
        with_vault.connect_activate(move |action, _| {
            let Some(inner) = weak.upgrade() else { return };
            let on = !action
                .state()
                .and_then(|s| s.get::<bool>())
                .unwrap_or(false);
            inner.folders.set_opens_with_vault(id, on);
        });
        actions.add_action(&with_vault);

        let busy = matches!(folder.state, FolderState::Working(_));
        let record_actions: [(&str, RecordAction); 3] = [
            ("show", Inner::show_in_file_manager),
            ("recovery", Inner::show_recovery_key),
            ("remove", Inner::confirm_remove),
        ];
        for (name, run) in record_actions {
            let action = gio::SimpleAction::new(name, None);
            action.set_enabled(!busy);
            let (record, weak) = (record.clone(), Rc::downgrade(self));
            action.connect_activate(move |_, _| {
                if let Some(inner) = weak.upgrade() {
                    run(&inner, &record);
                }
            });
            actions.add_action(&action);
        }
        actions
    }

    fn parent_window(&self) -> Option<gtk::Window> {
        self.list_group.root().and_downcast::<gtk::Window>()
    }

    fn show_in_file_manager(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        gtk::FileLauncher::new(Some(&gio::File::for_path(&record.mount))).launch(
            self.parent_window().as_ref(),
            None::<&gio::Cancellable>,
            |result| {
                if let Err(error) = result {
                    log::warn!("could not show the folder: {error}");
                }
            },
        );
    }

    fn choose_folder(self: &Rc<Self>, anchor: &gtk::Button) {
        let dialog = gtk::FileDialog::builder()
            .title(tr!("Protect a folder"))
            .modal(true)
            .build();
        let parent = anchor.root().and_downcast::<gtk::Window>();
        // The chooser is another window: no activity this one can see.
        let hold = SessionManager::hold(&self.state.session);
        let weak = Rc::downgrade(self);
        dialog.select_folder(parent.as_ref(), None::<&gio::Cancellable>, move |result| {
            drop(hold);
            let Some(inner) = weak.upgrade() else { return };
            if let Some(path) = result.ok().and_then(|folder| folder.path()) {
                inner.confirm_protect(path);
            }
        });
    }

    /// Count what the folder holds, off the main loop, then ask.
    fn confirm_protect(self: &Rc<Self>, path: PathBuf) {
        let weak = Rc::downgrade(self);
        let measured = path.clone();
        crate::ui::settings_dialog::run_background(
            move || ashypass_core::protected_folder::measure(&measured),
            move |size| {
                let Some(inner) = weak.upgrade() else { return };
                match size {
                    Ok((files, bytes)) => inner.show_protect_dialog(path, files, bytes),
                    Err(ashypass_core::Error::SpecialFiles { paths }) => {
                        inner.check_special_files(path, paths);
                    }
                    Err(ashypass_core::Error::NoAccess { paths }) => inner.show_message(
                        &tr!("“{name}” cannot be protected yet")
                            .replace("{name}", &folder_name(&path)),
                        &format!(
                            "{}\n\n{}",
                            tr!("Ashy Pass cannot read these files or folders, or cannot empty them because they belong to another user. Change their permissions or owner, or move them out of the folder, then try again."),
                            special_file_list(&path, &paths)
                        ),
                    ),
                    Err(error) => inner.show_message(
                        tr!("The folder was not protected"),
                        &crate::ui::errors::describe(&error),
                    ),
                }
            },
        );
    }

    /// The folder holds sockets, pipes or device files, which cannot be
    /// encrypted. Sockets and pipes no program uses are leftovers the
    /// person can have removed; anything else they must deal with first.
    fn check_special_files(self: &Rc<Self>, path: PathBuf, special: Vec<PathBuf>) {
        let weak = Rc::downgrade(self);
        let checked = special.clone();
        crate::ui::settings_dialog::run_background(
            move || {
                checked
                    .iter()
                    .all(|file| ashypass_core::protected_folder::is_leftover(file))
            },
            move |all_leftovers| {
                if let Some(inner) = weak.upgrade() {
                    inner.show_special_files_dialog(path, special, all_leftovers);
                }
            },
        );
    }

    fn show_special_files_dialog(
        self: &Rc<Self>,
        path: PathBuf,
        special: Vec<PathBuf>,
        all_leftovers: bool,
    ) {
        let explanation = if all_leftovers {
            trn!(
                "The folder holds a socket or pipe: a file programs use to talk to each other, which holds no data and cannot be encrypted. No program is using it now, so it can be removed.",
                "The folder holds {count} sockets or pipes: files programs use to talk to each other, which hold no data and cannot be encrypted. No program is using them now, so they can be removed.",
                special.len()
            )
        } else {
            trn!(
                "The folder holds a device file, or a socket or pipe in use by a program, which cannot be encrypted. Move it out of the folder, or close the program, then try again.",
                "The folder holds {count} sockets, pipes or device files, which cannot be encrypted, and some are devices or in use by a program. Move them out of the folder, or close the programs, then try again.",
                special.len()
            )
        }
        .replace("{count}", &special.len().to_string());
        let dialog = big_gtk_kit::alert::Alert::builder(Some(&self.list_group))
            .heading(tr!("“{name}” cannot be protected yet").replace("{name}", &folder_name(&path)))
            .body(format!(
                "{explanation}\n\n{}",
                special_file_list(&path, &special)
            ))
            .default_response("cancel")
            .close_response("cancel")
            .build();
        if !all_leftovers {
            dialog.add_response("cancel", tr!("Close"));
            dialog.present();
            return;
        }
        dialog.add_response("cancel", tr!("Cancel"));
        dialog.add_response("remove", tr!("Remove and Continue"));
        dialog.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
        let weak = Rc::downgrade(self);
        dialog.connect_response(Some("remove"), move |_, _| {
            let folder = path.clone();
            let removed = special.clone();
            let weak = weak.clone();
            crate::ui::settings_dialog::run_background(
                move || ashypass_core::protected_folder::remove_leftovers(&folder, &removed),
                {
                    let path = path.clone();
                    move |result| {
                        let Some(inner) = weak.upgrade() else { return };
                        match result {
                            // Counted again: the next step shows what moves.
                            Ok(()) => inner.confirm_protect(path),
                            Err(error) => inner.show_message(
                                tr!("The folder was not protected"),
                                &crate::ui::errors::describe(&error),
                            ),
                        }
                    }
                },
            );
        });
        dialog.present();
    }

    fn show_protect_dialog(self: &Rc<Self>, path: PathBuf, files: usize, bytes: u64) {
        let dialog = big_gtk_kit::alert::Alert::builder(Some(&self.list_group))
            .heading(tr!("Protect “{name}”?").replace("{name}", &folder_name(&path)))
            .body(protect_body(files, bytes))
            .default_response("protect")
            .close_response("cancel")
            .build();
        dialog.add_response("cancel", tr!("Cancel"));
        dialog.add_response("protect", tr!("Protect"));
        dialog.set_response_appearance("protect", adw::ResponseAppearance::Suggested);
        let with_vault = adw::SwitchRow::builder()
            .title(tr!("Open when Ashy Pass unlocks"))
            .active(true)
            .build();
        let list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .build();
        list.add_css_class("boxed-list");
        list.append(&with_vault);
        dialog.set_extra_child(Some(&list));
        let weak = Rc::downgrade(self);
        dialog.connect_response(Some("protect"), move |_, _| {
            let Some(inner) = weak.upgrade() else { return };
            let failed = Rc::downgrade(&inner);
            inner.folders.protect(
                path.clone(),
                with_vault.is_active(),
                Box::new(move |reason| {
                    if let Some(inner) = failed.upgrade() {
                        inner.show_message(tr!("The folder was not protected"), &reason);
                    }
                }),
            );
        });
        dialog.present();
    }

    fn show_recovery_key(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        let Some(key) = self.folders.recovery_key(record.id) else {
            return;
        };
        let dialog = big_gtk_kit::alert::Alert::builder(Some(&self.list_group))
            .heading(
                tr!("Recovery key of “{name}”").replace("{name}", &folder_name(&record.mount)),
            )
            .body(
                tr!("With this key and the hidden folder “{folder}”, the files open even without Ashy Pass, using the gocryptfs program. Keep it somewhere safe, away from this computer.")
                    .replace("{folder}", &folder_name(&record.cipher)),
            )
            .default_response("close")
            .close_response("close")
            .build();
        dialog.add_response("copy", tr!("Copy"));
        dialog.add_response("close", tr!("Close"));
        let label = gtk::Label::builder()
            .label(grouped_key(&key).as_str())
            .selectable(true)
            .margin_top(12)
            .margin_bottom(12)
            .margin_start(12)
            .margin_end(12)
            .build();
        label.add_css_class("monospace");
        let card = gtk::Box::new(gtk::Orientation::Vertical, 0);
        card.add_css_class("card");
        card.append(&label);
        dialog.set_extra_child(Some(&card));
        let state = self.state.clone();
        dialog.connect_response(Some("copy"), move |_, _| {
            crate::ui::widgets::copy_secret(&state, &key);
        });
        self.state.track_sensitive_dialog(&dialog);
        dialog.present();
    }

    fn confirm_remove(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        if !record.cipher.exists() {
            self.confirm_forget_lost(record);
            return;
        }
        let dialog = big_gtk_kit::alert::Alert::builder(Some(&self.list_group))
            .heading(
                tr!("Remove the protection of “{name}”?")
                    .replace("{name}", &folder_name(&record.mount)),
            )
            .body(tr!("Its files are decrypted back into the folder, readable by any program, and the hidden encrypted folder is deleted."))
            .default_response("cancel")
            .close_response("cancel")
            .build();
        dialog.add_response("cancel", tr!("Cancel"));
        dialog.add_response("remove", tr!("Remove protection"));
        dialog.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
        let record = record.clone();
        let weak = Rc::downgrade(self);
        dialog.connect_response(Some("remove"), move |_, _| {
            if let Some(inner) = weak.upgrade() {
                inner.folders.remove_protection(&record);
            }
        });
        dialog.present();
    }

    /// With the vault locked the folders page is out of sight, so a folder
    /// that stays open says why in a dialog.
    fn lock_reporting_failure(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        let (id, weak) = (record.id, Rc::downgrade(self));
        self.folders.lock_then(record, move |ok| {
            let Some(inner) = weak.upgrade().filter(|_| !ok) else {
                return;
            };
            let folder = inner
                .folders
                .folders()
                .into_iter()
                .find(|f| f.record.id == id);
            if let Some(folder) = folder {
                inner.show_message(
                    &folder_name(&folder.record.mount),
                    &state_line(&folder.state, folder.record.open_with_vault),
                );
            }
        });
    }

    fn confirm_forget_lost(self: &Rc<Self>, record: &ProtectedFolderRecord) {
        let dialog = big_gtk_kit::alert::Alert::builder(Some(&self.list_group))
            .heading(
                tr!("The encrypted files of “{name}” are gone")
                    .replace("{name}", &folder_name(&record.mount)),
            )
            .body(
                tr!("The hidden folder {path} was deleted or moved. If it is in the trash, restore it and choose Open. Otherwise remove the folder from the list: what is left in it becomes an ordinary folder.")
                    .replace("{path}", &display_path(&record.cipher)),
            )
            .default_response("cancel")
            .close_response("cancel")
            .build();
        dialog.add_response("cancel", tr!("Cancel"));
        // Forgetting drops the folder's key: a hidden folder that was only
        // moved, or sits on an unplugged drive, then opens with this alone.
        dialog.add_response("recovery", tr!("Recovery key…"));
        dialog.add_response("forget", tr!("Remove from list"));
        dialog.set_response_appearance("forget", adw::ResponseAppearance::Destructive);
        let (shown, weak) = (record.clone(), Rc::downgrade(self));
        dialog.connect_response(Some("recovery"), move |_, _| {
            if let Some(inner) = weak.upgrade() {
                inner.show_recovery_key(&shown);
            }
        });
        let (record, weak) = (record.clone(), Rc::downgrade(self));
        dialog.connect_response(Some("forget"), move |_, _| {
            if let Some(inner) = weak.upgrade() {
                inner.folders.forget_lost(&record);
            }
        });
        dialog.present();
    }

    fn show_message(&self, heading: &str, body: &str) {
        let dialog = big_gtk_kit::alert::Alert::builder(Some(&self.list_group))
            .heading(heading)
            .body(body)
            .default_response("close")
            .close_response("close")
            .build();
        dialog.add_response("close", tr!("Close"));
        dialog.present();
    }
}

/// How many special files the dialog names; the rest are counted.
const SPECIAL_FILES_SHOWN: usize = 8;

/// `special`, one per line and inside `folder`, the first few named.
fn special_file_list(folder: &Path, special: &[PathBuf]) -> String {
    let mut lines: Vec<String> = special
        .iter()
        .take(SPECIAL_FILES_SHOWN)
        .map(|file| match file.strip_prefix(folder) {
            Ok(inside) if !inside.as_os_str().is_empty() => inside.display().to_string(),
            _ => file.display().to_string(),
        })
        .collect();
    let rest = special.len().saturating_sub(SPECIAL_FILES_SHOWN);
    if rest > 0 {
        lines.push(
            trn!("and {count} more", "and {count} more", rest)
                .replace("{count}", &rest.to_string()),
        );
    }
    lines.join("\n")
}

fn protect_body(files: usize, bytes: u64) -> String {
    if files == 0 {
        return tr!("It is empty: what you put in it from now on is encrypted.").to_string();
    }
    let moves = trn!(
        "Its {count} file ({size}) moves into the encrypted area, on the same disk. Leave it alone until it finishes.",
        "Its {count} files ({size}) move into the encrypted area, on the same disk. Leave them alone until it finishes.",
        files
    )
    .replace("{count}", &files.to_string())
    .replace("{size}", &glib::format_size(bytes));
    format!(
        "{moves}\n\n{}",
        tr!("On an SSD, traces of the original files can stay on the disk until they are overwritten. For real secrets, protect an empty folder and put the files in afterwards.")
    )
}

/// The 64 hex digits in lines of four groups of eight, easy to copy by hand.
fn grouped_key(key: &str) -> String {
    let groups: Vec<&str> = key
        .as_bytes()
        .chunks(8)
        .filter_map(|chunk| std::str::from_utf8(chunk).ok())
        .collect();
    groups
        .chunks(4)
        .map(|line| line.join("-"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn row_subtitle(record: &ProtectedFolderRecord, state: &FolderState) -> String {
    format!(
        "{}\n{}",
        display_path(&record.mount),
        state_line(state, record.open_with_vault)
    )
}

pub(crate) fn state_line(state: &FolderState, open_with_vault: bool) -> String {
    match state {
        FolderState::Open => tr!("Unlocked").to_string(),
        FolderState::Locked if open_with_vault => tr!("Locked · opens with Ashy Pass").to_string(),
        FolderState::Locked => tr!("Locked").to_string(),
        FolderState::Working(progress) if progress.total > 0 => trn!(
            "Moving files: {done} of {total}",
            "Moving files: {done} of {total}",
            progress.total
        )
        .replace("{done}", &progress.done.to_string())
        .replace("{total}", &progress.total.to_string()),
        FolderState::Working(_) => tr!("Working…").to_string(),
        FolderState::InUse(programs) if programs.is_empty() => {
            tr!("Still open: files in it are in use").to_string()
        }
        FolderState::InUse(programs) => {
            tr!("Still open: in use by {programs}").replace("{programs}", &programs.join(", "))
        }
        FolderState::Failed(reason) => tr!("Did not work: {reason}").replace("{reason}", reason),
    }
}

fn state_icon(state: &FolderState) -> gtk::Image {
    let (name, class) = match state {
        FolderState::Open => ("folder-open-symbolic", None),
        FolderState::Working(_) => ("folder-symbolic", None),
        FolderState::Locked => ("changes-prevent-symbolic", Some("accent")),
        FolderState::InUse(_) | FolderState::Failed(_) => {
            ("dialog-warning-symbolic", Some("warning"))
        }
    };
    let icon = gtk::Image::builder().icon_name(name).pixel_size(24).build();
    if let Some(class) = class {
        icon.add_css_class(class);
    }
    icon.set_accessible_role(gtk::AccessibleRole::Presentation);
    icon
}

/// The page with folders: heading, the protect action, the list and how it works.
fn list_page(protect: &gtk::Button, list_group: &adw::PreferencesGroup) -> gtk::ScrolledWindow {
    let content = page_content();
    content.append(&page_heading(
        tr!("Protected folders"),
        Some(tr!(
            "Their files stay encrypted on the disk. They open when you unlock Ashy Pass and lock with it."
        )),
    ));
    protect.add_css_class("pill");
    protect.add_css_class("suggested-action");
    protect.set_halign(gtk::Align::Start);
    content.append(protect);
    content.append(list_group);
    content.append(&explanation_group(tr!("How it works"), &[
        (
            "changes-prevent-symbolic",
            tr!("Locked, nobody can read them"),
            tr!("Names and contents are encrypted, in a hidden folder next to the protected one that stays encrypted when copied to a backup or a cloud. While the folder is open, a program that copies the folder around it, such as a cloud client, copies its files unencrypted."),
        ),
        (
            "dialog-password-symbolic",
            tr!("No extra password"),
            tr!("Each folder has its own key, kept in your vault. It comes along in vault backups."),
        ),
        (
            "system-file-manager-symbolic",
            tr!("Also in the file manager"),
            tr!("Right-click a folder in Files, Dolphin or Nemo to protect, open or lock it."),
        ),
    ]));
    gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .child(
            &adw::Clamp::builder()
                .maximum_size(720)
                .child(&content)
                .build(),
        )
        .build()
}

fn empty_page() -> EmptyState {
    let empty = EmptyState::new();
    empty.set(
        "folder-symbolic",
        tr!("No protected folders"),
        tr!("Choose a folder and Ashy Pass encrypts what is in it. It opens when you unlock the vault and locks with it."),
    );
    empty
}

#[cfg(test)]
mod tests {
    use super::grouped_key;

    #[test]
    fn recovery_key_groups_by_eight() {
        let digits: String = ('a'..='h').collect::<String>().repeat(8);
        let line = ["abcdefgh"; 4].join("-");
        assert_eq!(grouped_key(&digits), format!("{line}\n{line}"));
    }
}
