//! Preferences dialog — ported from the original `ui/settings_dialog.py`.
//!
//! Pages:
//! - Security: change master password, auto-lock timeout, clipboard auto-clear
//! - Appearance: show favicons toggle
//! - Import/Export: scaffolding for task #10 (CSV / Aegis / andOTP)
//! - Cloud Backup: scaffolding for task #11 (Google Drive)

use crate::session::SessionManager;
use crate::state::SharedState;
use crate::{tr, trn};
use adw::prelude::*;
use ashypass_core::config::MIN_MASTER_PASSWORD_LENGTH;
use ashypass_core::settings::Settings;
use gtk::gio;
use std::cell::RefCell;
use std::rc::Rc;

mod appearance;
mod audit;
mod browser;
mod cloud;
mod folder_sync;
mod import_export;
mod nextcloud;
mod public_api;
mod security;
mod trash;
#[expect(
    dead_code,
    reason = "FIDO2 settings page, not yet offered in the dialog"
)]
mod two_factor;

pub(crate) use appearance::apply_color_scheme;
use appearance::*;
use audit::*;
use browser::*;
use cloud::*;
use import_export::*;
use nextcloud::*;
// Re-exported for the dev-only preview harness in `ui::preview`.
pub(crate) use nextcloud::{present_sync_failure_dialog, present_sync_success_dialog};
pub use public_api::*;
use security::*;
use trash::*;

type RenderSlot = Rc<RefCell<Option<Rc<dyn Fn()>>>>;
type NextcloudSyncResult = Result<ashypass_core::sync::SyncReport, ashypass_core::Error>;
type AuditResult = Result<ashypass_core::audit::Report, String>;

enum NextcloudSyncMessage {
    Progress(ashypass_core::sync::NextcloudSyncProgress),
    Finished(NextcloudSyncResult),
}

#[derive(Clone)]
struct NextcloudProgressUi {
    dialog: big_gtk_kit::dialog::Dialog,
    spinner: gtk::Spinner,
    title: gtk::Label,
    detail: gtk::Label,
    progress: gtk::ProgressBar,
}

/// Pages Settings can open on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Protection,
    Sync,
    Browser,
}

/// Open Settings on `page`. Returns the dialog, so a caller can follow its
/// closing.
pub fn present(
    parent: &impl IsA<gtk::Widget>,
    state: SharedState,
    window_toast: adw::ToastOverlay,
    page: Page,
) -> adw::PreferencesDialog {
    let dialog = adw::PreferencesDialog::builder()
        .title(tr!("Settings"))
        .search_enabled(true)
        .content_width(760)
        .content_height(680)
        .build();
    // Toasts raised from inside the dialog must show over it.
    let toast = Toaster::Dialog(dialog.downgrade(), window_toast);

    let protection = adw::PreferencesPage::builder()
        .title(tr!("Protection"))
        .icon_name("security-high-symbolic")
        .build();
    populate_protection(&protection, state.clone(), toast.clone());
    let settings = Rc::new(RefCell::new(Settings::load()));
    populate_audit(&protection, state.clone(), settings.clone(), toast.clone());

    let sync = adw::PreferencesPage::builder()
        .title(tr!("Synchronization"))
        .icon_name("emblem-synchronizing-symbolic")
        .build();
    populate_sync(&sync, state.clone(), toast.clone());

    let browser = adw::PreferencesPage::builder()
        .title(tr!("Browser"))
        .icon_name("web-browser-symbolic")
        .build();
    populate_browser(&browser, state.clone(), toast.clone());

    let appearance = adw::PreferencesPage::builder()
        .title(tr!("Appearance"))
        // Not preferences-desktop-appearance-symbolic: Adwaita draws it with
        // embedded bitmaps, which GTK 4.22 never frees (29 MB, big-gtk-kit).
        .icon_name("color-select-symbolic")
        .build();
    populate_appearance(&appearance, settings, state.clone());

    dialog.add(&protection);
    dialog.add(&sync);
    dialog.add(&browser);
    dialog.add(&appearance);
    dialog.set_visible_page(match page {
        Page::Protection => &protection,
        Page::Sync => &sync,
        Page::Browser => &browser,
    });

    // Reading or changing settings is not idle time: hold off auto-lock
    // while the dialog is open (capped in SessionManager). The lock warning
    // would show behind the dialog, out of reach.
    SessionManager::inhibit(&state.session);
    {
        let state = state.clone();
        dialog.connect_closed(move |_| SessionManager::release(&state.session));
    }
    state.track_sensitive_dialog(&dialog);
    dialog.present(Some(parent));
    dialog
}

/// Where a settings page sends its toasts: the preferences dialog itself, or
/// an overlay when a section is shown in another dialog or page.
#[derive(Clone)]
pub enum Toaster {
    Overlay(adw::ToastOverlay),
    /// The dialog, with the main window's overlay for results that arrive
    /// after the dialog was closed (uploads, exports, …).
    Dialog(glib::WeakRef<adw::PreferencesDialog>, adw::ToastOverlay),
}

impl Toaster {
    pub fn add_toast(&self, toast: adw::Toast) {
        // Messages carry file names, entry titles and server errors: show
        // them as plain text, never as Pango markup.
        toast.set_use_markup(false);
        match self {
            Self::Overlay(overlay) => overlay.add_toast(toast),
            Self::Dialog(dialog, fallback) => match dialog.upgrade() {
                Some(dialog) if dialog.is_mapped() => dialog.add_toast(toast),
                _ => fallback.add_toast(toast),
            },
        }
    }
}

impl From<adw::ToastOverlay> for Toaster {
    fn from(overlay: adw::ToastOverlay) -> Self {
        Self::Overlay(overlay)
    }
}

fn show_toast(overlay: &Toaster, message: &str) {
    overlay.add_toast(
        adw::Toast::builder()
            .use_markup(false)
            .title(message)
            .timeout(4)
            .build(),
    );
}

fn show_message_dialog(parent: Option<&gtk::Window>, heading: &str, body: &str) {
    let dialog = big_gtk_kit::alert::Alert::builder(parent)
        .heading(heading)
        .body(body)
        .build();
    dialog.add_response("ok", tr!("OK"));
    dialog.set_default_response(Some("ok"));
    dialog.present();
}

fn show_nextcloud_progress_dialog(parent: Option<&gtk::Window>) -> NextcloudProgressUi {
    let dialog = big_gtk_kit::dialog::Dialog::builder(parent)
        .title(tr!("Synchronizing Nextcloud"))
        .content_width(420)
        .build();

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_top(24)
        .margin_bottom(24)
        .margin_start(24)
        .margin_end(24)
        .build();

    let spinner = gtk::Spinner::new();
    spinner.set_halign(gtk::Align::Center);
    spinner.start();
    content.append(&spinner);

    let title = gtk::Label::builder()
        .label(tr!("Preparing synchronization"))
        .xalign(0.5)
        .build();
    title.add_css_class("title-3");
    content.append(&title);

    let detail = gtk::Label::builder()
        .label(tr!("Waiting for Nextcloud..."))
        .xalign(0.5)
        .wrap(true)
        .build();
    detail.add_css_class("dim-label");
    content.append(&detail);

    let progress = gtk::ProgressBar::new();
    progress.set_show_text(true);
    progress.set_text(Some(tr!("Starting...")));
    progress.pulse();
    content.append(&progress);

    dialog.set_child(Some(&content));
    dialog.present();

    NextcloudProgressUi {
        dialog,
        spinner,
        title,
        detail,
        progress,
    }
}

fn update_nextcloud_progress(
    ui: &NextcloudProgressUi,
    progress: ashypass_core::sync::NextcloudSyncProgress,
) {
    ui.title.set_text(nextcloud_phase_label(progress.phase));
    if progress.total == 0 {
        ui.detail.set_text(tr!("Waiting for Nextcloud..."));
        ui.progress.set_text(Some(tr!("Working…")));
        ui.progress.pulse();
        return;
    }

    let current = progress.current.min(progress.total);
    let fraction = current as f64 / progress.total as f64;
    let percent = (fraction * 100.0).round() as u8;
    ui.progress.set_fraction(fraction);
    ui.progress.set_text(Some(&format!("{percent}%")));
    ui.detail
        .set_text(&format!("{current}/{} ({percent}%)", progress.total));
}

fn nextcloud_phase_label(phase: ashypass_core::sync::NextcloudSyncPhase) -> &'static str {
    use ashypass_core::sync::NextcloudSyncPhase;
    match phase {
        NextcloudSyncPhase::Preparing => tr!("Preparing synchronization"),
        NextcloudSyncPhase::ApplyingDeletes => tr!("Applying local deletions"),
        NextcloudSyncPhase::FetchingRemote => tr!("Fetching remote passwords"),
        NextcloudSyncPhase::SyncingFolders => tr!("Syncing folders"),
        NextcloudSyncPhase::SyncingLocal => tr!("Sending local changes"),
        NextcloudSyncPhase::PullingRemote => tr!("Downloading remote changes"),
        NextcloudSyncPhase::Finishing => tr!("Finishing synchronization"),
    }
}

fn is_database_backup_name(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("passwords-")
        .and_then(|name| name.strip_suffix(".db"))
    else {
        return false;
    };
    let Some((date, time)) = stem.split_once('-') else {
        return false;
    };
    date.len() == 8
        && time.len() == 6
        && date.bytes().all(|byte| byte.is_ascii_digit())
        && time.bytes().all(|byte| byte.is_ascii_digit())
}

fn temporary_snapshot_path(provider: &str) -> std::path::PathBuf {
    let nonce = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default();
    ashypass_core::config::data_dir().join(format!(
        ".{provider}-snapshot-{}-{}.db",
        std::process::id(),
        nonce
    ))
}

fn restore_destination() -> std::path::PathBuf {
    let stamp = chrono::Utc::now().format("%Y%m%d-%H%M%S");
    let nonce = chrono::Utc::now().timestamp_subsec_nanos();
    ashypass_core::config::data_dir().join(format!("passwords-restored-{stamp}-{:08x}.db", nonce))
}

/// Check a typed master password on a worker (Argon2 is memory-hard and
/// would freeze the window); `done` gets the answer on the main thread.
pub(crate) fn verify_master_in_background<F>(state: &SharedState, password: &str, done: F)
where
    F: FnOnce(bool) + 'static,
{
    let hash = match state.vault.borrow().master_hash() {
        Ok(hash) => hash,
        Err(_) => return done(false),
    };
    let password = zeroize::Zeroizing::new(password.to_string());
    run_background(
        move || ashypass_core::crypto::argon2_kdf::verify_master(&password, &hash).unwrap_or(false),
        done,
    );
}

pub(crate) fn run_background<T, F, C>(task: F, complete: C)
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
    C: FnOnce(T) + 'static,
{
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = sender.send(task());
    });
    let complete = Rc::new(RefCell::new(Some(complete)));
    glib::timeout_add_local(
        std::time::Duration::from_millis(50),
        move || match receiver.try_recv() {
            Ok(result) => {
                // Release the borrow before running the continuation: it is
                // arbitrary user code and may re-enter this cell.
                let continuation = complete.borrow_mut().take();
                if let Some(complete) = continuation {
                    complete(result);
                }
                glib::ControlFlow::Break
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => glib::ControlFlow::Continue,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                log::error!("background operation terminated without a result");
                glib::ControlFlow::Break
            }
        },
    );
}
