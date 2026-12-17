//! Main window: navigation sidebar, the page stack and the shared unlock
//! screen.
//!
//! The sidebar lists destinations only — *My passwords*, *Verification
//! codes*, *Password generator*, then *Backups* and *Settings*. Locking is a
//! button, not a page; external drives live under *Tools* in the main menu.
//! Before a vault exists the sidebar is hidden: the first-run screen stands
//! alone, with nothing to wander off to.
//!
//! Pages that need the vault show the shared unlock screen while it is
//! locked; *Password generator* keeps working. A password created on that page
//! survives the unlock: *Save to vault…* asks to unlock and then opens the
//! entry form with the same value.
//!
//! Width breakpoints collapse the list/details split first and then the
//! sidebar, so the window stays usable from phone-like widths up.

use crate::protected_folders::{FolderRequest, ProtectedFolders};
use crate::session::SessionManager;
use crate::state::SharedState;
use crate::tr;
use crate::trn;
use crate::ui::backups_view::BackupsView;
use crate::ui::first_steps::{self, FirstStepsCard, Progress, Step};
use crate::ui::protected_folders_view::ProtectedFoldersView;
use crate::ui::unlock_view::UnlockView;
use crate::ui::vault_view::EntryShortcut;
use crate::ui::widgets::Chrome;
use crate::ui::{
    drives_view::DrivesView, generator_view::GeneratorView, settings_dialog, totp_view::TotpView,
    vault_view::VaultView,
};
use adw::prelude::*;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::rc::Rc;
use zeroize::Zeroizing;

type WindowAction = Box<dyn Fn(&Rc<MainWindowInner>)>;

const DEFAULT_WIDTH: i32 = 960;
const DEFAULT_HEIGHT: i32 = 720;
const MIN_WIDTH: i32 = 360;
const MIN_HEIGHT: i32 = 480;
/// Window class registered in Big Gnome Center's window blur profiles.
const WINDOW_CSS_CLASS: &str = "ashypass";

/// Destinations shown in the sidebar, in order.
const NAV: &[(&str, &str)] = &[
    ("vault", "dialog-password-symbolic"),
    ("totp", "security-high-symbolic"),
    ("folders", "changes-prevent-symbolic"),
    ("generator", "list-add-symbolic"),
    ("backups", "document-save-symbolic"),
    ("settings", "emblem-system-symbolic"),
];

fn nav_label(name: &str) -> &'static str {
    match name {
        "vault" => tr!("My passwords"),
        "totp" => tr!("Verification codes"),
        "folders" => tr!("Protected folders"),
        "generator" => tr!("Password generator"),
        "backups" => tr!("Backups"),
        "settings" => tr!("Settings"),
        "drives" => tr!("External drives"),
        _ => "",
    }
}

fn requires_vault(page: &str) -> bool {
    matches!(page, "vault" | "totp" | "folders" | "backups")
}

pub struct MainWindow {
    pub window: adw::ApplicationWindow,
    inner: Rc<MainWindowInner>,
}

struct MainWindowInner {
    state: SharedState,
    window: adw::ApplicationWindow,
    toast_overlay: adw::ToastOverlay,
    split: adw::OverlaySplitView,
    nav_list: gtk::ListBox,
    lock_button: gtk::Button,
    lock_banner: adw::Banner,
    gate: gtk::Stack,
    pages: gtk::Stack,
    current: Cell<&'static str>,
    pending_page: Cell<Option<&'static str>>,
    /// Settings asked for while the vault was locked, opened once it unlocks.
    pending_settings: Cell<Option<settings_dialog::Page>>,
    /// A password created on the generator page while the vault was locked,
    /// waiting for the unlock to open the entry form.
    pending_password: RefCell<Option<Zeroizing<String>>>,
    /// A file-manager request that needs the vault, waiting for the unlock.
    pending_folder: RefCell<Option<(FolderRequest, PathBuf)>>,
    banner_timer: RefCell<Option<glib::SourceId>>,
    unlock_view: Rc<UnlockView>,
    vault_view: Rc<VaultView>,
    totp_view: Rc<TotpView>,
    generator_view: GeneratorView,
    protected_folders: Rc<ProtectedFolders>,
    folders_view: ProtectedFoldersView,
    backups_view: Rc<BackupsView>,
    first_steps: FirstStepsCard,
    /// "No backup yet", above the list once there is something to lose.
    backup_banner: adw::Banner,
    auto_sync: crate::auto_sync::Handle,
    folder_sync: crate::folder_sync::Handle,
    /// Quitting was checked: the protected folders locked, or the person
    /// chose to leave some open.
    quit_checked: Cell<bool>,
    /// A quit is locking folders or asking: a second request waits for it.
    quit_pending: Cell<bool>,
}

impl MainWindow {
    pub fn new(app: &adw::Application, state: SharedState) -> Self {
        let window = adw::ApplicationWindow::builder()
            .application(app)
            .title("Ashy Pass")
            .default_width(DEFAULT_WIDTH)
            .default_height(DEFAULT_HEIGHT)
            .width_request(MIN_WIDTH)
            .height_request(MIN_HEIGHT)
            .build();
        // Big Gnome Center applies its window blur to windows registered by
        // this class (GNOME 51); it has no effect anywhere else.
        window.add_css_class(WINDOW_CSS_CLASS);

        let toast_overlay = adw::ToastOverlay::new();
        let split = adw::OverlaySplitView::builder()
            .min_sidebar_width(190.0)
            .max_sidebar_width(250.0)
            .sidebar_width_fraction(0.22)
            .build();

        let menu = gio::Menu::new();
        big_gtk_kit::menu::append_shared_section(&menu, Some(tr!("Tools")), "main-tools", || {
            let tools = gio::Menu::new();
            tools.append(Some(tr!("External drives")), Some("win.drives"));
            tools
        });
        big_gtk_kit::menu::append_shared_section(&menu, None, "main-help", || {
            let help = gio::Menu::new();
            help.append(Some(tr!("First steps")), Some("win.first-steps"));
            help.append(Some(tr!("Keyboard shortcuts")), Some("win.shortcuts"));
            help.append(Some(tr!("About Ashy Pass")), Some("app.about"));
            help
        });
        big_gtk_kit::menu::append_shared_section(&menu, None, "main-quit", || {
            let quit = gio::Menu::new();
            quit.append(Some(tr!("Quit")), Some("app.quit"));
            quit
        });
        let chrome = Chrome {
            split: split.clone(),
            menu,
        };

        // ---- Pages -----------------------------------------------------
        let unlock_view = UnlockView::new(state.clone());
        let vault_view = VaultView::new(state.clone(), toast_overlay.clone(), &chrome);
        let totp_view = TotpView::new(state.clone(), toast_overlay.clone(), &chrome);
        let generator_view = GeneratorView::new(state.clone(), toast_overlay.clone(), &chrome);
        let protected_folders = ProtectedFolders::new(state.clone());
        let folders_view =
            ProtectedFoldersView::new(state.clone(), protected_folders.clone(), &chrome);
        let backups_view = BackupsView::new(state.clone(), toast_overlay.clone(), &chrome);
        let first_steps = FirstStepsCard::new();
        let backup_banner = adw::Banner::builder()
            .title(tr!("No backup made on this computer yet"))
            .button_label(tr!("Make a backup"))
            .revealed(false)
            .build();
        vault_view.add_top(&backup_banner);
        vault_view.add_top(&first_steps.root);
        let drives_view = DrivesView::new(toast_overlay.clone());
        let drives_page = adw::ToolbarView::new();
        let drives_title = gtk::Label::new(Some(tr!("External drives")));
        drives_title.add_css_class("heading");
        drives_page.add_top_bar(&chrome.header(Some(drives_title.upcast_ref())));
        drives_page.set_content(Some(&drives_view.root));

        // Not homogeneous: a stack asks for the width of its widest page,
        // hidden ones included, and one wide page kept the whole window
        // from narrowing to a phone's width.
        let pages = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .transition_duration(150)
            .hhomogeneous(false)
            .build();
        pages.add_named(&vault_view.root, Some("vault"));
        pages.add_named(&totp_view.root, Some("totp"));
        pages.add_named(&folders_view.root, Some("folders"));
        pages.add_named(&generator_view.root, Some("generator"));
        pages.add_named(&backups_view.root, Some("backups"));
        pages.add_named(&drives_page, Some("drives"));

        let unlock_page = adw::ToolbarView::new();
        unlock_page.add_top_bar(&chrome.header(None));
        unlock_page.set_content(Some(&unlock_view.root));

        let gate = gtk::Stack::builder()
            .transition_type(gtk::StackTransitionType::Crossfade)
            .transition_duration(150)
            .hhomogeneous(false)
            .vexpand(true)
            .build();
        gate.add_named(&unlock_page, Some("unlock"));
        gate.add_named(&pages, Some("pages"));

        // Pre-lock warning: a banner, not a small toast, with time to react.
        let lock_banner = adw::Banner::builder()
            .button_label(tr!("Keep using"))
            .revealed(false)
            .build();
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.append(&lock_banner);
        content.append(&gate);
        split.set_content(Some(&content));

        // ---- Sidebar ---------------------------------------------------
        let sidebar_toolbar = adw::ToolbarView::new();
        let sidebar_header = adw::HeaderBar::builder()
            .show_end_title_buttons(false)
            .build();
        let brand = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(8)
            .build();
        let brand_icon = gtk::Image::builder()
            .icon_name("ashypass")
            .pixel_size(24)
            .build();
        brand_icon.set_accessible_role(gtk::AccessibleRole::Presentation);
        let brand_label = gtk::Label::new(Some("Ashy Pass"));
        brand_label.add_css_class("heading");
        brand.append(&brand_icon);
        brand.append(&brand_label);
        sidebar_header.set_title_widget(Some(&brand));
        sidebar_toolbar.add_top_bar(&sidebar_header);

        let nav_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .build();
        nav_list.add_css_class("navigation-sidebar");
        nav_list.update_property(&[gtk::accessible::Property::Label(tr!("Sections"))]);
        for (name, icon) in NAV {
            let row = gtk::ListBoxRow::new();
            row.set_widget_name(name);
            let row_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(12)
                .margin_top(4)
                .margin_bottom(4)
                .margin_start(4)
                .margin_end(4)
                .build();
            let image = gtk::Image::from_icon_name(icon);
            image.set_accessible_role(gtk::AccessibleRole::Presentation);
            row_box.append(&image);
            row_box.append(
                &gtk::Label::builder()
                    .label(nav_label(name))
                    .xalign(0.0)
                    .hexpand(true)
                    .ellipsize(gtk::pango::EllipsizeMode::End)
                    .build(),
            );
            row.set_child(Some(&row_box));
            if *name == "backups" {
                // Separate the everyday destinations from the rest.
                let separator = gtk::ListBoxRow::builder()
                    .selectable(false)
                    .activatable(false)
                    .can_focus(false)
                    .child(&gtk::Separator::new(gtk::Orientation::Horizontal))
                    .build();
                separator.add_css_class("ashy-nav-separator");
                separator.set_accessible_role(gtk::AccessibleRole::Separator);
                nav_list.append(&separator);
            }
            nav_list.append(&row);
        }
        let nav_scroll = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&nav_list)
            .build();

        let lock_button = gtk::Button::builder()
            .margin_start(12)
            .margin_end(12)
            .margin_bottom(12)
            .margin_top(6)
            .visible(false)
            .tooltip_text(tr!("Lock the vault now (Ctrl+L)"))
            .build();
        let lock_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(10)
            .build();
        lock_box.append(&gtk::Image::from_icon_name("system-lock-screen-symbolic"));
        lock_box.append(&gtk::Label::new(Some(tr!("Lock"))));
        lock_button.set_child(Some(&lock_box));
        lock_button.add_css_class("ashy-lock-button");

        let sidebar_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
        sidebar_box.append(&nav_scroll);
        sidebar_box.append(&lock_button);
        sidebar_toolbar.set_content(Some(&sidebar_box));
        split.set_sidebar(Some(&sidebar_toolbar));

        toast_overlay.set_child(Some(&split));
        window.set_content(Some(&toast_overlay));

        // ---- Adaptive breakpoints -------------------------------------
        let medium = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
            adw::BreakpointConditionLengthType::MaxWidth,
            1400.0,
            adw::LengthUnit::Sp,
        ));
        medium.add_setter(&vault_view.root, "collapsed", Some(&true.to_value()));
        let narrow = adw::Breakpoint::new(adw::BreakpointCondition::new_length(
            adw::BreakpointConditionLengthType::MaxWidth,
            620.0,
            adw::LengthUnit::Sp,
        ));
        narrow.add_setter(&vault_view.root, "collapsed", Some(&true.to_value()));
        narrow.add_setter(&split, "collapsed", Some(&true.to_value()));
        {
            // Code rows go on two lines (not a setter: rows are rebuilt).
            let totp = Rc::downgrade(&totp_view);
            narrow.connect_apply(move |_| {
                if let Some(totp) = totp.upgrade() {
                    totp.set_narrow(true);
                }
            });
            let totp = Rc::downgrade(&totp_view);
            narrow.connect_unapply(move |_| {
                if let Some(totp) = totp.upgrade() {
                    totp.set_narrow(false);
                }
            });
        }
        big_gtk_kit::breakpoint::add(&window, medium);
        big_gtk_kit::breakpoint::add(&window, narrow);

        let auto_sync = crate::auto_sync::install(state.clone(), toast_overlay.clone());
        let folder_sync = crate::folder_sync::install(state.clone(), toast_overlay.clone());

        let inner = Rc::new(MainWindowInner {
            state: state.clone(),
            window: window.clone(),
            toast_overlay: toast_overlay.clone(),
            split,
            nav_list,
            lock_button: lock_button.clone(),
            lock_banner,
            gate,
            pages,
            current: Cell::new("vault"),
            pending_page: Cell::new(None),
            pending_settings: Cell::new(None),
            pending_password: RefCell::new(None),
            pending_folder: RefCell::new(None),
            banner_timer: RefCell::new(None),
            unlock_view: unlock_view.clone(),
            vault_view: vault_view.clone(),
            totp_view: totp_view.clone(),
            generator_view,
            protected_folders,
            folders_view,
            backups_view,
            first_steps,
            backup_banner,
            auto_sync,
            folder_sync,
            quit_checked: Cell::new(false),
            quit_pending: Cell::new(false),
        });

        wire(&inner, app);
        // The vault starts locked, so do its folders: one left open by an
        // Ashy Pass that did not quit cleanly locks here.
        inner.protected_folders.on_vault_locked();

        // Apply the persisted auto-lock delay.
        {
            let s = state.settings();
            state.session.borrow_mut().timeout_seconds = s.lock_timeout.max(15);
        }

        if !inner.has_vault() {
            inner.split.set_show_sidebar(false);
        }

        // Startup: one try at the opt-in keyring unlock, then the vault.
        if !inner.unlock_view.try_keyring_unlock() {
            inner.show_page("vault");
            inner.unlock_view.focus();
        }

        Self { window, inner }
    }

    pub fn present(&self) {
        self.window.present();
    }

    /// A request from the file manager menus. Locking needs nothing more;
    /// protecting and opening wait for the vault to unlock.
    pub fn folder_request(&self, request: FolderRequest, path: PathBuf) {
        self.window.present();
        let inner = &self.inner;
        if request != FolderRequest::Lock && !inner.unlocked() {
            *inner.pending_folder.borrow_mut() = Some((request, path));
            inner.show_page("folders");
            return;
        }
        if inner.unlocked() {
            inner.show_page("folders");
        }
        inner.folders_view.request(request, path);
    }

    /// Quit once the protected folders are locked, or the person chose to
    /// leave the ones still in use open.
    pub fn request_quit(&self) {
        self.inner.request_quit();
    }

    /// Ashy Pass is quitting: lock every protected folder that can be.
    pub fn lock_folders_now(&self) {
        self.inner.protected_folders.lock_all_now();
    }

    /// Lock from outside the window (screen lock, suspend).
    pub fn lock_handle(&self) -> Rc<dyn Fn()> {
        let weak = Rc::downgrade(&self.inner);
        Rc::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.lock_now(false);
            }
        })
    }

    #[cfg(debug_assertions)]
    pub fn dev(&self) -> DevHandle {
        DevHandle {
            inner: self.inner.clone(),
        }
    }
}

fn wire(inner: &Rc<MainWindowInner>, app: &adw::Application) {
    {
        let weak = Rc::downgrade(inner);
        inner.window.connect_close_request(move |_| {
            let Some(inner) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if inner.quit_checked.get() {
                return glib::Propagation::Proceed;
            }
            inner.request_quit();
            glib::Propagation::Stop
        });
    }
    // Sidebar selection.
    {
        let weak = Rc::downgrade(inner);
        inner.nav_list.connect_row_activated(move |_, row| {
            let Some(inner) = weak.upgrade() else { return };
            let name = row.widget_name();
            if let Some(page) = NAV.iter().map(|(n, _)| *n).find(|n| *n == name.as_str()) {
                inner.on_nav(page);
            }
        });
    }
    // Only activation navigates: a click both selects and activates a row,
    // and reacting to both opened Settings twice.
    {
        let weak = Rc::downgrade(inner);
        inner.lock_button.connect_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.lock_now(false);
            }
        });
    }

    // First steps: each step opens its place; hiding is remembered.
    {
        let weak = Rc::downgrade(inner);
        inner.first_steps.set_on_step(move |step| {
            if let Some(inner) = weak.upgrade() {
                inner.open_step(step);
            }
        });
        let weak = Rc::downgrade(inner);
        inner.first_steps.set_on_hide(move || {
            let Some(inner) = weak.upgrade() else { return };
            if let Err(e) = inner.state.update_settings(|s| s.show_first_steps = false) {
                log::warn!("could not save settings: {e}");
            }
            inner.refresh_first_steps();
            inner.toast(
                tr!("First steps hidden. The main menu brings them back."),
                5,
            );
        });
        let weak = Rc::downgrade(inner);
        inner.backup_banner.connect_button_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.show_page("backups");
            }
        });
        let weak = Rc::downgrade(inner);
        let _permanent = inner.state.events.subscribe(move |event| {
            use crate::events::AppEvent;
            if matches!(
                event,
                AppEvent::VaultChanged
                    | AppEvent::VaultChangedBySync
                    | AppEvent::FolderSyncChanged
                    | AppEvent::SyncStatusChanged
            ) {
                if let Some(inner) = weak.upgrade() {
                    inner.refresh_first_steps();
                }
            }
        });
    }

    // Unlock screen → back to where the user was going.
    {
        let weak = Rc::downgrade(inner);
        inner.unlock_view.set_on_unlocked(Box::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.on_unlocked();
            }
        }));
    }
    {
        let weak = Rc::downgrade(inner);
        inner.unlock_view.set_on_import_help(Box::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.show_import_help();
            }
        }));
    }
    {
        let weak = Rc::downgrade(inner);
        inner
            .generator_view
            .panel
            .set_on_primary(Box::new(move |value| {
                if let Some(inner) = weak.upgrade() {
                    inner.save_generated(Zeroizing::new(value));
                }
            }));
    }
    {
        let weak = Rc::downgrade(inner);
        inner.vault_view.set_on_import(Box::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.show_page("backups");
                inner.backups_view.show_import();
            }
        }));
    }
    {
        let weak = Rc::downgrade(inner);
        inner
            .backups_view
            .set_on_replace(Box::new(move |path, master, file_password| {
                if let Some(inner) = weak.upgrade() {
                    inner.replace_vault(path, master, file_password);
                }
            }));
    }
    {
        let weak = Rc::downgrade(inner);
        inner.vault_view.set_on_trash(Box::new(move || {
            if let Some(inner) = weak.upgrade() {
                settings_dialog::present_trash(&inner.window, inner.state.clone());
            }
        }));
    }

    // Idle lock and its warning.
    {
        let weak = Rc::downgrade(inner);
        let cb: Rc<dyn Fn()> = Rc::new(move || {
            if let Some(inner) = weak.upgrade() {
                inner.lock_now(true);
            }
        });
        inner.state.session.borrow_mut().set_lock_callback(cb);
    }
    {
        let weak = Rc::downgrade(inner);
        let cb: Rc<dyn Fn(u64)> = Rc::new(move |remaining| {
            if let Some(inner) = weak.upgrade() {
                inner.show_lock_warning(remaining);
                inner
                    .state
                    .events
                    .emit(crate::events::AppEvent::SessionWarning {
                        seconds_left: remaining,
                    });
            }
        });
        inner.state.session.borrow_mut().set_warning_callback(cb);
    }
    {
        let weak = Rc::downgrade(inner);
        inner.lock_banner.connect_button_clicked(move |_| {
            if let Some(inner) = weak.upgrade() {
                SessionManager::on_activity(&inner.state.session);
                inner.hide_lock_warning();
            }
        });
    }

    // Window-wide activity tracker (key + click). Capture phase: entries
    // consume key presses before they bubble back to the window.
    {
        let key = gtk::EventControllerKey::new();
        key.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = Rc::downgrade(inner);
        key.connect_key_pressed(move |_, _, _, _| {
            if let Some(inner) = weak.upgrade() {
                inner.on_user_activity();
            }
            glib::Propagation::Proceed
        });
        inner.window.add_controller(key);
    }
    // Type-to-search: on My passwords and Verification codes, typing anywhere
    // in the window filters the list, without clicking the search box first.
    // Bubble phase, so a focused text field or button keeps its own keys.
    {
        let key = gtk::EventControllerKey::new();
        key.set_propagation_phase(gtk::PropagationPhase::Bubble);
        let weak = Rc::downgrade(inner);
        key.connect_key_pressed(move |_, keyval, _, modifiers| {
            let Some(inner) = weak.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if inner.type_to_search(keyval, modifiers) {
                glib::Propagation::Stop
            } else {
                glib::Propagation::Proceed
            }
        });
        inner.window.add_controller(key);
    }
    {
        let click = gtk::GestureClick::new();
        click.set_propagation_phase(gtk::PropagationPhase::Capture);
        let weak = Rc::downgrade(inner);
        click.connect_pressed(move |_, _, _, _| {
            if let Some(inner) = weak.upgrade() {
                inner.on_user_activity();
            }
        });
        inner.window.add_controller(click);
    }

    // Scrolling and moving the pointer are use too (reading a long list or
    // the settings). Throttled: they fire many times a second.
    {
        let last = Rc::new(std::cell::Cell::new(std::time::Instant::now()));
        let touch = {
            let weak = Rc::downgrade(inner);
            move || {
                if last.get().elapsed() < std::time::Duration::from_secs(2) {
                    return;
                }
                last.set(std::time::Instant::now());
                if let Some(inner) = weak.upgrade() {
                    inner.on_user_activity();
                }
            }
        };
        let touch = Rc::new(touch);
        let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::BOTH_AXES);
        scroll.set_propagation_phase(gtk::PropagationPhase::Capture);
        {
            let touch = touch.clone();
            scroll.connect_scroll(move |_, _, _| {
                touch();
                glib::Propagation::Proceed
            });
        }
        inner.window.add_controller(scroll);
        let motion = gtk::EventControllerMotion::new();
        motion.set_propagation_phase(gtk::PropagationPhase::Capture);
        motion.connect_motion(move |_, _, _| touch());
        inner.window.add_controller(motion);
    }

    // ---- Actions and shortcuts ------------------------------------------
    let window = &inner.window;
    let add_action = |name: &str, accels: &[&str], run: WindowAction| {
        let action = gio::SimpleAction::new(name, None);
        let weak = Rc::downgrade(inner);
        action.connect_activate(move |_, _| {
            if let Some(inner) = weak.upgrade() {
                run(&inner);
            }
        });
        window.add_action(&action);
        if !accels.is_empty() {
            app.set_accels_for_action(&format!("win.{name}"), accels);
        }
    };
    add_action("search", &["<Primary>f"], Box::new(|i| i.focus_search()));
    add_action(
        "settings",
        &["<Primary>comma"],
        Box::new(|i| i.open_settings()),
    );
    add_action("new-entry", &["<Primary>n"], Box::new(|i| i.new_entry()));
    add_action(
        "lock",
        &["<Primary>l"],
        Box::new(|i| {
            if i.state.vault.borrow().is_unlocked() {
                i.lock_now(false);
            }
        }),
    );
    add_action(
        "nav-vault",
        &["<Primary>1"],
        Box::new(|i| i.show_page("vault")),
    );
    add_action(
        "nav-totp",
        &["<Primary>2"],
        Box::new(|i| i.show_page("totp")),
    );
    add_action(
        "nav-generator",
        &["<Primary>3"],
        Box::new(|i| i.show_page("generator")),
    );
    add_action(
        "nav-backups",
        &["<Primary>4"],
        Box::new(|i| i.show_page("backups")),
    );
    // On the access focused in the list or open in the details. Not plain
    // Ctrl+C: that copies selected text everywhere else.
    for (name, accel, shortcut) in [
        ("copy-user", "<Primary>b", EntryShortcut::User),
        (
            "copy-password",
            "<Primary><Shift>c",
            EntryShortcut::Password,
        ),
        ("copy-code", "<Primary>t", EntryShortcut::Code),
        ("open-website", "<Primary>u", EntryShortcut::Website),
    ] {
        add_action(
            name,
            &[accel],
            Box::new(move |i| i.entry_shortcut(shortcut)),
        );
    }
    add_action("drives", &[], Box::new(|i| i.show_page("drives")));
    add_action(
        "first-steps",
        &[],
        Box::new(|i| {
            if i.unlocked() && i.window.visible_dialog().is_none() {
                i.show_first_steps();
            }
        }),
    );
    add_action(
        "shortcuts",
        &["<Primary>question", "F1"],
        Box::new(|i| show_shortcuts_window(&i.window)),
    );
}

impl MainWindowInner {
    fn has_vault(&self) -> bool {
        self.state
            .vault
            .borrow()
            .has_master_password()
            .unwrap_or(false)
    }

    fn unlocked(&self) -> bool {
        self.state.session.borrow().is_authenticated() && self.state.vault.borrow().is_unlocked()
    }

    fn toast(&self, message: &str, timeout: u32) {
        self.toast_overlay.add_toast(
            adw::Toast::builder()
                .use_markup(false)
                .title(message)
                .timeout(timeout)
                .build(),
        );
    }

    fn on_nav(self: &Rc<Self>, page: &'static str) {
        if page == "settings" {
            self.open_settings();
            // Settings is a dialog, not a place: keep the current page
            // highlighted.
            self.highlight_nav(self.current.get());
            return;
        }
        self.show_page(page);
    }

    fn highlight_nav(&self, page: &str) {
        let mut index = 0;
        let mut found = None;
        while let Some(row) = self.nav_list.row_at_index(index) {
            if row.widget_name() == page {
                found = Some(row);
                break;
            }
            index += 1;
        }
        self.nav_list.select_row(found.as_ref());
    }

    fn show_page(self: &Rc<Self>, page: &'static str) {
        self.pending_settings.set(None);
        self.current.set(page);
        self.highlight_nav(page);
        self.pages.set_visible_child_name(page);
        if requires_vault(page) && !self.unlocked() {
            self.pending_page.set(Some(page));
            // Already on the unlock screen (moving between locked pages):
            // keep what was typed and skip the keyring query.
            if self.gate.visible_child_name().as_deref() != Some("unlock") {
                self.unlock_view.refresh();
            }
            self.gate.set_visible_child_name("unlock");
            self.unlock_view.focus();
        } else {
            self.gate.set_visible_child_name("pages");
        }
        self.window
            .set_title(Some(&format!("{} — Ashy Pass", nav_label(page))));
        if page == "vault" {
            // Back from making a backup or an import.
            self.refresh_first_steps();
        }
        if page == "folders" && self.unlocked() {
            self.folders_view.refresh();
        }
        if self.split.is_collapsed() {
            self.split.set_show_sidebar(false);
        }
        self.lock_button.set_visible(self.unlocked());
    }

    fn on_unlocked(self: &Rc<Self>) {
        self.lock_button.set_visible(true);
        // The vault was just created: bring the sidebar in (collapsed, it
        // stays an overlay opened by its button).
        if !self.split.is_collapsed() {
            self.split.set_show_sidebar(true);
        }
        self.vault_view.on_unlocked();
        self.totp_view.on_unlocked();
        self.backups_view.on_unlocked();
        self.auto_sync.on_vault_unlocked();
        self.folder_sync.on_vault_unlocked();
        self.protected_folders.on_vault_unlocked();
        let settings = self.pending_settings.take();
        let target = self.pending_page.take().unwrap_or(self.current.get());
        self.show_page(target);
        self.refresh_first_steps();
        if self.unlock_view.take_created() {
            self.show_first_steps();
        }
        if let Some(password) = self.pending_password.borrow_mut().take() {
            self.show_page("vault");
            self.vault_view.show_add_dialog(Some(password));
        }
        if let Some(page) = settings {
            self.open_settings_page(page);
        }
        if let Some((request, path)) = self.pending_folder.borrow_mut().take() {
            self.show_page("folders");
            self.folders_view.request(request, path);
        }
    }

    /// Quit once no protected folder is left open, or the person chose to.
    fn request_quit(self: &Rc<Self>) {
        if self.quit_checked.get() {
            self.quit();
            return;
        }
        if self.quit_pending.replace(true) {
            return;
        }
        let weak = Rc::downgrade(self);
        self.protected_folders.lock_for_quit(move |still_open| {
            let Some(inner) = weak.upgrade() else { return };
            if still_open.is_empty() {
                inner.quit();
            } else {
                inner.confirm_quit(&still_open);
            }
        });
    }

    fn quit(&self) {
        self.quit_checked.set(true);
        if let Some(app) = self.window.application() {
            app.quit();
        }
    }

    fn confirm_quit(self: &Rc<Self>, still_open: &[crate::protected_folders::FolderView]) {
        let lines: Vec<String> = still_open
            .iter()
            .map(|folder| {
                format!(
                    "{}: {}",
                    crate::ui::protected_folders_view::folder_name(&folder.record.mount),
                    crate::ui::protected_folders_view::state_line(
                        &folder.state,
                        folder.record.open_with_vault
                    )
                )
            })
            .collect();
        let dialog = big_gtk_kit::alert::Alert::builder(Some(&self.window))
            .heading(
                trn!(
                    "A protected folder is still open",
                    "{count} protected folders are still open",
                    still_open.len()
                )
                .replace("{count}", &still_open.len().to_string()),
            )
            .body(format!(
                "{}\n\n{}",
                lines.join("\n"),
                tr!("Close the programs using them, then try again. Quitting now leaves them readable by any program until Ashy Pass locks them.")
            ))
            .default_response("retry")
            .close_response("cancel")
            .build();
        dialog.add_response("cancel", tr!("Cancel"));
        dialog.add_response("quit", tr!("Quit Anyway"));
        dialog.add_response("retry", tr!("Try again"));
        dialog.set_response_appearance("quit", adw::ResponseAppearance::Destructive);
        dialog.set_response_appearance("retry", adw::ResponseAppearance::Suggested);
        let weak = Rc::downgrade(self);
        dialog.connect_response(None, move |_, response| {
            let Some(inner) = weak.upgrade() else { return };
            inner.quit_pending.set(false);
            match response {
                "quit" => inner.quit(),
                "retry" => inner.request_quit(),
                _ => {}
            }
        });
        dialog.present();
    }

    /// The single lock path for every trigger: sidebar button, Ctrl+L and
    /// the idle timer. Every view drops its secrets and open dialogs close.
    fn lock_now(self: &Rc<Self>, idle: bool) {
        self.hide_lock_warning();
        crate::clipboard::clear_now();
        let closed = self.state.close_sensitive_dialogs();
        self.state.vault.borrow_mut().lock();
        SessionManager::mark_locked(&self.state.session);
        self.vault_view.on_locked();
        self.totp_view.on_locked();
        self.backups_view.on_locked();
        self.protected_folders.on_vault_locked();
        self.unlock_view.on_locked();
        self.generator_view.panel.regenerate();
        crate::favicons::clear_cache();
        self.lock_button.set_visible(false);
        if requires_vault(self.current.get()) {
            self.pending_page.set(Some(self.current.get()));
            self.gate.set_visible_child_name("unlock");
            self.unlock_view.focus();
        }
        self.state
            .events
            .emit(crate::events::AppEvent::SessionLocked);
        if closed > 0 {
            self.toast(
                tr!("Vault locked. Open windows were closed; unsaved changes were discarded."),
                6,
            );
        } else if idle {
            self.toast(tr!("Vault locked after a period of inactivity"), 4);
        }
    }

    fn on_user_activity(&self) {
        SessionManager::on_activity(&self.state.session);
        if self.lock_banner.is_revealed() {
            self.hide_lock_warning();
        }
    }

    fn show_lock_warning(self: &Rc<Self>, remaining: u64) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(remaining);
        let update = {
            let banner = self.lock_banner.clone();
            move || {
                let left = deadline
                    .saturating_duration_since(std::time::Instant::now())
                    .as_secs();
                banner.set_title(
                    &trn!(
                        "The vault will lock in {} second because of inactivity.",
                        "The vault will lock in {} seconds because of inactivity.",
                        left as usize
                    )
                    .replace("{}", &left.to_string()),
                );
                left
            }
        };
        update();
        self.lock_banner.set_revealed(true);
        if let Some(id) = self.banner_timer.borrow_mut().take() {
            big_gtk_kit::source::remove(id);
        }
        let weak = Rc::downgrade(self);
        let id = glib::timeout_add_seconds_local(1, move || {
            let left = update();
            if left == 0 {
                // Either the lock happened (and hid the banner) or an open
                // form is holding it off; a frozen "0 seconds" helps no one.
                if let Some(inner) = weak.upgrade() {
                    *inner.banner_timer.borrow_mut() = None;
                    inner.lock_banner.set_revealed(false);
                }
                return glib::ControlFlow::Break;
            }
            glib::ControlFlow::Continue
        });
        *self.banner_timer.borrow_mut() = Some(id);
    }

    fn hide_lock_warning(&self) {
        if let Some(id) = self.banner_timer.borrow_mut().take() {
            big_gtk_kit::source::remove(id);
        }
        self.lock_banner.set_revealed(false);
    }

    fn save_generated(self: &Rc<Self>, value: Zeroizing<String>) {
        if self.unlocked() {
            self.show_page("vault");
            self.vault_view.show_add_dialog(Some(value));
            return;
        }
        *self.pending_password.borrow_mut() = Some(value);
        self.show_page("vault");
        self.toast(
            tr!("Unlock the vault to save the new password. It will not be lost."),
            6,
        );
    }

    fn new_entry(self: &Rc<Self>) {
        // Not behind an open dialog: Ctrl+N inside the entry form would
        // stack a second form.
        if !self.unlocked() || self.window.visible_dialog().is_some() {
            return;
        }
        if self.current.get() == "totp" {
            self.totp_view.show_add_dialog();
        } else {
            self.show_page("vault");
            self.vault_view.show_add_dialog(None);
        }
    }

    /// Send a printable key to the current page's search box. Returns true
    /// when the key was used.
    fn type_to_search(&self, keyval: gtk::gdk::Key, modifiers: gtk::gdk::ModifierType) -> bool {
        if !self.unlocked()
            || self.gate.visible_child_name().as_deref() != Some("pages")
            // A dialog owns the keyboard; never type behind it.
            || self.window.visible_dialog().is_some()
            || modifiers.intersects(
                gtk::gdk::ModifierType::CONTROL_MASK
                    | gtk::gdk::ModifierType::ALT_MASK
                    | gtk::gdk::ModifierType::SUPER_MASK
                    | gtk::gdk::ModifierType::META_MASK,
            )
        {
            return false;
        }
        let Some(ch) = keyval.to_unicode() else {
            return false;
        };
        if ch.is_control() || ch.is_whitespace() {
            return false;
        }
        let entry = match self.current.get() {
            "vault" => self.vault_view.search_entry_for_typing(),
            "totp" => self.totp_view.search_entry(),
            _ => return false,
        };
        if entry.has_focus() {
            return false;
        }
        // Continue the current search rather than replacing it, and keep
        // the focus there so the next keys go straight to the box.
        entry.grab_focus();
        let mut position = entry.text().chars().count() as i32;
        entry.insert_text(&ch.to_string(), &mut position);
        entry.set_position(position);
        true
    }

    fn entry_shortcut(self: &Rc<Self>, shortcut: EntryShortcut) {
        if !self.unlocked()
            || self.window.visible_dialog().is_some()
            || self.current.get() != "vault"
        {
            return;
        }
        self.vault_view.run_shortcut(shortcut);
    }

    fn focus_search(self: &Rc<Self>) {
        // Not behind an open dialog: Ctrl+N inside the entry form would
        // stack a second form.
        if !self.unlocked() || self.window.visible_dialog().is_some() {
            return;
        }
        match self.current.get() {
            "totp" => self.totp_view.focus_search(),
            _ => {
                self.show_page("vault");
                self.vault_view.focus_search();
            }
        }
    }

    fn open_settings(self: &Rc<Self>) {
        self.open_settings_page(settings_dialog::Page::Protection);
    }

    fn open_settings_page(self: &Rc<Self>, page: settings_dialog::Page) {
        // Ctrl+, twice, or over the entry form, must not stack dialogs.
        if self.window.visible_dialog().is_some() {
            return;
        }
        // Settings can weaken the vault's protection: they open only after
        // the same unlock as the vault.
        if !self.unlocked() {
            if self.gate.visible_child_name().as_deref() != Some("unlock") {
                self.unlock_view.refresh();
            }
            self.gate.set_visible_child_name("unlock");
            self.unlock_view.focus();
            self.pending_settings.set(Some(page));
            return;
        }
        let dialog = settings_dialog::present(
            &self.window,
            self.state.clone(),
            self.toast_overlay.clone(),
            page,
        );
        // The browser, sync and PIN steps are set up in there.
        let weak = Rc::downgrade(self);
        dialog.connect_closed(move |_| {
            if let Some(inner) = weak.upgrade() {
                inner.refresh_first_steps();
            }
        });
    }

    /// What is set up already, for the first-steps card.
    fn first_steps_progress(&self) -> Progress {
        let entries = self.state.vault.borrow().list(None).unwrap_or_default();
        let settings = self.state.settings();
        Progress {
            backup: crate::ui::backups_view::load_status().is_some(),
            passwords: !entries.is_empty(),
            browser: settings.browser_extension,
            sync: self.state.folder_account.borrow().is_some()
                || self.state.nextcloud.borrow().is_logged_in(),
            codes: entries.iter().any(|e| e.has_totp),
            pin: self.state.vault.borrow().is_quick_unlock_available()
                || settings
                    .quick_unlock
                    .as_ref()
                    .is_some_and(|p| p.is_configured()),
        }
    }

    /// Show the first-steps card while it is wanted and not finished, and
    /// otherwise the backup reminder when there is something to lose.
    fn refresh_first_steps(&self) {
        if !self.unlocked() {
            return;
        }
        let mut show_card = self.state.settings().show_first_steps;
        let progress = self.first_steps_progress();
        if show_card && progress.all_done() {
            show_card = false;
            if let Err(e) = self.state.update_settings(|s| s.show_first_steps = false) {
                log::warn!("could not save settings: {e}");
            }
        }
        if show_card {
            self.first_steps.update(&progress);
        }
        self.first_steps.root.set_visible(show_card);
        self.backup_banner
            .set_revealed(!show_card && progress.passwords && !progress.backup);
    }

    fn open_step(self: &Rc<Self>, step: Step) {
        match step {
            Step::Backup => self.show_page("backups"),
            Step::Passwords => {
                self.show_page("backups");
                self.backups_view.show_import();
            }
            Step::Browser => self.open_settings_page(settings_dialog::Page::Browser),
            Step::Sync => self.open_settings_page(settings_dialog::Page::Sync),
            Step::Codes => self.show_page("totp"),
            Step::Pin => self.open_settings_page(settings_dialog::Page::Protection),
        }
    }

    /// After creating a vault, or from the main menu: the welcome, and the
    /// card back above the list.
    fn show_first_steps(self: &Rc<Self>) {
        if let Err(e) = self.state.update_settings(|s| s.show_first_steps = true) {
            log::warn!("could not save settings: {e}");
        }
        self.show_page("vault");
        self.refresh_first_steps();
        // Asked for: open, whatever the vault holds.
        self.first_steps.set_expanded(true);
        let weak = Rc::downgrade(self);
        first_steps::show_welcome(&self.window, move || {
            if let Some(inner) = weak.upgrade() {
                inner.open_step(Step::Passwords);
            }
        });
    }

    fn show_import_help(self: &Rc<Self>) {
        let dialog = big_gtk_kit::alert::Alert::builder(Some(&self.window))
            .heading(tr!("Bring your passwords"))
            .body(tr!(
                "From another app: create your vault first, then open Backups → Import passwords.\n\nFrom a copy made by Ashy Pass: restore it now. The vault will open with the master password of the copy."
            ))
            .close_response("ok")
            .build();
        dialog.add_response("ok", tr!("Understood"));
        dialog.add_response("restore", tr!("Restore a backup…"));
        dialog.set_default_response(Some("ok"));
        let weak = Rc::downgrade(self);
        dialog.connect_response(None, move |_, response| {
            if response == "restore" {
                if let Some(inner) = weak.upgrade() {
                    inner.backups_view.show_restore(&inner.window);
                }
            }
        });
        dialog.present();
    }

    /// Swap the live vault for a validated backup. The open vault is closed
    /// first (the restore refuses while another connection could still
    /// write), the core keeps a copy of the current file, and the restored
    /// vault reopens locked.
    fn replace_vault(
        self: &Rc<Self>,
        candidate: std::path::PathBuf,
        master: Zeroizing<String>,
        file_password: Option<Zeroizing<String>>,
    ) {
        if self.unlocked() {
            self.lock_now(false);
        }
        let live = ashypass_core::config::database_path();
        let placeholder_path = ashypass_core::config::data_dir()
            .join(format!(".restore-placeholder-{}.db", std::process::id()));
        let placeholder = match ashypass_core::db::Vault::open(&placeholder_path) {
            Ok(v) => v,
            Err(e) => {
                self.toast(
                    &format!(
                        "{}: {}",
                        tr!("Nothing was restored"),
                        crate::ui::errors::describe(&e)
                    ),
                    6,
                );
                return;
            }
        };
        // Dropping the old vault closes its connection and checkpoints it.
        drop(self.state.install_vault(placeholder));
        self.toast(tr!("Restoring the copy…"), 3);
        let weak = Rc::downgrade(self);
        let worker_live = live.clone();
        crate::ui::settings_dialog::run_background_task(
            move || {
                ashypass_core::backup::restore_db_snapshot_with(
                    &worker_live,
                    &candidate,
                    &master,
                    file_password.as_deref().map(|s| s.as_str()),
                )
            },
            move |outcome| {
                let Some(inner) = weak.upgrade() else { return };
                // Reopen the live file whatever happened: on failure it is
                // still the previous vault, untouched.
                match ashypass_core::db::Vault::open(&live) {
                    Ok(vault) => {
                        drop(inner.state.install_vault(vault));
                        for suffix in ["", "-wal", "-shm"] {
                            let mut path = placeholder_path.clone().into_os_string();
                            path.push(suffix);
                            let _ = std::fs::remove_file(path);
                        }
                    }
                    Err(e) => {
                        // Never let the empty placeholder pose as the user's
                        // vault: stop here and ask for a restart.
                        log::error!("could not reopen the vault after restore: {e}");
                        let dialog = big_gtk_kit::alert::Alert::builder(Some(&inner.window))
                            .heading(tr!("The vault could not be reopened"))
                            .body(format!("{}\n\n{}", tr!("Ashy Pass will close. Open it again to continue; your vault file was not deleted."), crate::ui::errors::describe(&e)))
                            .build();
                        dialog.add_response("quit", tr!("Close Ashy Pass"));
                        let window = inner.window.clone();
                        dialog.connect_response(None, move |_, _| {
                            if let Some(app) = window.application() {
                                app.quit();
                            }
                        });
                        dialog.present();
                        return;
                    }
                }
                inner
                    .state
                    .events
                    .emit(crate::events::AppEvent::VaultChanged);
                inner.unlock_view.refresh();
                inner.show_page("vault");
                let (heading, body) = match outcome {
                    Ok(done) => (
                        tr!("Backup restored").to_string(),
                        match done.previous_copy {
                            Some(previous) => format!(
                                "{}\n\n{}\n{}",
                                tr!("Unlock with the master password of the copy."),
                                tr!("The previous vault was kept at:"),
                                previous.display()
                            ),
                            None => tr!("Unlock with the master password of the copy.").to_string(),
                        },
                    ),
                    Err(e) => (
                        tr!("Nothing was restored").to_string(),
                        format!(
                            "{}\n\n{}",
                            tr!("Your vault was not changed."),
                            crate::ui::errors::describe(&e)
                        ),
                    ),
                };
                let dialog = big_gtk_kit::alert::Alert::builder(Some(&inner.window))
                    .heading(heading)
                    .body(body)
                    .build();
                dialog.add_response("ok", tr!("OK"));
                dialog.present();
            },
        );
    }
}

fn show_shortcuts_window(parent: &adw::ApplicationWindow) {
    let dialog = big_gtk_kit::dialog::Dialog::builder(Some(parent))
        .title(tr!("Keyboard shortcuts"))
        .content_width(520)
        .content_height(560)
        .build();
    let toolbar = adw::ToolbarView::new();
    toolbar.add_top_bar(&adw::HeaderBar::new());
    let page = adw::PreferencesPage::new();
    let groups: &[(&str, &[(&str, &str)])] = &[
        (
            tr!("Navigation"),
            &[
                ("Ctrl+1", tr!("My passwords")),
                ("Ctrl+2", tr!("Verification codes")),
                ("Ctrl+3", tr!("Password generator")),
                ("Ctrl+4", tr!("Backups")),
                ("Ctrl+F", tr!("Go to search")),
            ],
        ),
        (
            tr!("Vault"),
            &[
                ("Ctrl+N", tr!("Add password")),
                ("Ctrl+B", tr!("Copy the user")),
                ("Ctrl+Shift+C", tr!("Copy the password")),
                ("Ctrl+T", tr!("Copy the verification code")),
                ("Ctrl+U", tr!("Open the website")),
                ("Ctrl+L", tr!("Lock")),
            ],
        ),
        (
            tr!("Application"),
            &[
                ("Ctrl+,", tr!("Settings")),
                ("F1 / Ctrl+?", tr!("Keyboard shortcuts")),
                ("Ctrl+Q", tr!("Quit")),
            ],
        ),
    ];
    for (group_title, shortcuts) in groups {
        let group = adw::PreferencesGroup::builder().title(*group_title).build();
        for (accel, label) in *shortcuts {
            let row = adw::ActionRow::builder().title(*label).build();
            let key_label = gtk::Label::builder()
                .label(*accel)
                .css_classes(vec!["dim-label".to_string(), "monospace".to_string()])
                .build();
            row.add_suffix(&key_label);
            group.add(&row);
        }
        page.add(&group);
    }
    toolbar.set_content(Some(&page));
    dialog.set_child(Some(&toolbar));
    dialog.present();
}

// ============================================================================
// Development harness (debug builds only)
// ============================================================================

/// Drives the window from a script for visual checks. Never compiled into
/// release builds, and refuses to run against anything but a throwaway
/// data directory.
#[cfg(debug_assertions)]
pub struct DevHandle {
    inner: Rc<MainWindowInner>,
}

#[cfg(debug_assertions)]
impl DevHandle {
    pub fn run_step(&self, step: &str) {
        let inner = &self.inner;
        let (cmd, arg) = step.split_once(':').unwrap_or((step, ""));
        match cmd {
            "unlock" => inner.unlock_view.dev_submit(arg),
            "page" => {
                if let Some((name, _)) = NAV.iter().find(|(n, _)| *n == arg) {
                    inner.show_page(name);
                } else if arg == "drives" {
                    inner.show_page("drives");
                }
            }
            "open-first" => inner.vault_view.dev_open_first(),
            "search" => inner.vault_view.dev_search(arg),
            "add" => inner.vault_view.show_add_dialog(None),
            "add-code" => inner.totp_view.show_add_dialog(),
            "settings" => inner.open_settings(),
            // settings-page:<index> — switch the open Settings dialog's page.
            "settings-page" => {
                if let Some(dialog) = inner
                    .window
                    .visible_dialog()
                    .and_then(|d| d.downcast::<adw::PreferencesDialog>().ok())
                {
                    let mut pages = Vec::new();
                    collect_pages(dialog.upcast_ref(), &mut pages);
                    if let Some(page) = pages.get(arg.parse().unwrap_or(0)) {
                        dialog.set_visible_page(page);
                    }
                }
            }
            "lock" => inner.lock_now(false),
            "warn" => inner.show_lock_warning(arg.parse().unwrap_or(20)),
            "protect-folder" => inner
                .folders_view
                .request(FolderRequest::Protect, arg.into()),
            "lock-folder" => inner.folders_view.request(FolderRequest::Lock, arg.into()),
            // The window's close button, which asks before quitting with a
            // protected folder still open; `quit` skips that.
            "close-window" => inner.window.close(),
            // folder-menu:<action>: an item of the first protected folder's menu.
            "folder-menu" => {
                let menu = find_widget(&inner.folders_view.root.clone().upcast(), &|w| {
                    w.is::<gtk::MenuButton>()
                });
                match menu {
                    Some(menu) => {
                        if let Err(error) = menu.activate_action(&format!("folder.{arg}"), None) {
                            eprintln!("dev: {error}");
                        }
                    }
                    None => eprintln!("dev: no protected folder"),
                }
            }
            "gen-kind" => inner.generator_view.panel.dev_set_kind(arg),
            "gen-expand" => inner.generator_view.panel.dev_expand(arg != "0"),
            "save-generated" => {
                inner.save_generated(Zeroizing::new("Dev-Generated-Pass-123".into()))
            }
            "close-dialogs" => {
                inner.state.close_sensitive_dialogs();
            }
            "export" => {
                // export:<path>|<file password>
                if let Some((path, password)) = arg.split_once('|') {
                    let vault = inner.state.vault.borrow();
                    match ashypass_core::importers::ashy::export_vault(&vault, path, password) {
                        Ok(n) => eprintln!("dev: exported {n} entries to {path}"),
                        Err(e) => eprintln!("dev: export failed: {e}"),
                    }
                }
            }
            "replace" => {
                // replace:<path>|<master>|<file password>
                let parts: Vec<&str> = arg.splitn(3, '|').collect();
                if let [path, master, file] = parts[..] {
                    inner.replace_vault(
                        path.into(),
                        Zeroizing::new(master.to_string()),
                        Some(Zeroizing::new(file.to_string())),
                    );
                }
            }
            "import-csv" => crate::ui::import_flow::analyse(
                inner.state.clone(),
                inner.toast_overlay.clone(),
                inner.window.clone().upcast(),
                ashypass_core::importers::ImportSource::Csv,
                arg.into(),
            ),
            "clip-test" => {
                crate::clipboard::copy("clip-secret-123", 0);
                if let Some(display) = gtk::gdk::Display::default() {
                    let clipboard = display.clipboard();
                    eprintln!("dev: clipboard formats: {}", clipboard.formats().to_str());
                    clipboard.read_text_async(None::<&gio::Cancellable>, |res| {
                        eprintln!(
                            "dev: clipboard text = {:?}",
                            res.ok().flatten().map(|s| s.to_string())
                        );
                    });
                }
            }
            "click" => {
                // click:<button label> — in the open dialog, else anywhere
                // in the window. A check button is toggled.
                let root: gtk::Widget = match inner.window.visible_dialog() {
                    Some(dialog) => dialog.upcast(),
                    None => inner.window.clone().upcast(),
                };
                match find_widget(&root, &|w| {
                    button_label(w).as_deref() == Some(arg)
                        || w.downcast_ref::<gtk::MenuButton>()
                            .is_some_and(|m| m.tooltip_text().as_deref() == Some(arg))
                        || w.downcast_ref::<gtk::Button>()
                            .is_some_and(|b| b.tooltip_text().as_deref() == Some(arg))
                        || w.downcast_ref::<gtk::CheckButton>().is_some_and(|c| {
                            c.label().as_deref() == Some(arg)
                                || c.child()
                                    .and_downcast::<gtk::Label>()
                                    .is_some_and(|l| l.label() == arg)
                        })
                }) {
                    Some(w) => {
                        if let Some(check) = w.downcast_ref::<gtk::CheckButton>() {
                            check.set_active(!check.is_active());
                            eprintln!("dev: toggled {arg}");
                        } else if let Some(menu) = w.downcast_ref::<gtk::MenuButton>() {
                            menu.popup();
                            eprintln!("dev: opened menu {arg}");
                        } else if let Ok(button) = w.downcast::<gtk::Button>() {
                            button.emit_clicked();
                            eprintln!("dev: clicked {arg}");
                        }
                    }
                    None => eprintln!("dev: no button {arg}"),
                }
            }
            "expand" => {
                // expand:<row title> — open an expander row.
                let found = find_widget(&inner.window.clone().upcast(), &|w| {
                    w.downcast_ref::<adw::ExpanderRow>()
                        .is_some_and(|row| row.title() == arg)
                });
                match found.and_then(|w| w.downcast::<adw::ExpanderRow>().ok()) {
                    Some(row) => row.set_expanded(true),
                    None => eprintln!("dev: no expander {arg}"),
                }
            }
            "switch" => {
                // switch:<row title> — flip a switch row.
                let found = find_widget(&inner.window.clone().upcast(), &|w| {
                    w.downcast_ref::<adw::PreferencesRow>()
                        .is_some_and(|row| row.title() == arg)
                });
                match found {
                    Some(w) if w.is::<adw::SwitchRow>() => {
                        let row = w.downcast::<adw::SwitchRow>().expect("checked");
                        row.set_active(!row.is_active());
                    }
                    Some(w) => match w
                        .downcast_ref::<adw::ActionRow>()
                        .and_then(|row| row.activatable_widget())
                        .and_then(|s| s.downcast::<gtk::Switch>().ok())
                    {
                        Some(switch) => {
                            big_gtk_kit::switch::set_active(&switch, !switch.is_active())
                        }
                        None => eprintln!("dev: {arg} is not a switch"),
                    },
                    None => eprintln!("dev: no switch {arg}"),
                }
            }
            "fill" => {
                // fill:<row title>=<text> — type into an entry row, or into
                // a search field by its placeholder.
                let (title, text) = arg.split_once('=').unwrap_or((arg, ""));
                if let Some(search) = find_widget(&inner.window.clone().upcast(), &|w| {
                    w.downcast_ref::<gtk::SearchEntry>()
                        .is_some_and(|e| e.placeholder_text().as_deref() == Some(title))
                }) {
                    if let Ok(search) = search.downcast::<gtk::SearchEntry>() {
                        search.set_text(text);
                    }
                    return;
                }
                // The last match: a dialog on top comes after the page below.
                let mut rows = Vec::new();
                collect_entry_rows(&inner.window.clone().upcast(), title, &mut rows);
                match rows.pop() {
                    Some(row) => row.set_text(text),
                    None => eprintln!("dev: no field {title}"),
                }
            }
            "focus" => {
                // focus:<entry row title> — focus (and scroll to) a field.
                let mut rows = Vec::new();
                collect_entry_rows(&inner.window.clone().upcast(), arg, &mut rows);
                match rows.pop() {
                    Some(row) => {
                        row.grab_focus();
                    }
                    None => eprintln!("dev: no field {arg}"),
                }
            }
            "scroll" => {
                // scroll:<pixels> — scroll the open dialog's page.
                if let Some(dialog) = inner.window.visible_dialog() {
                    let mut scrolled = Vec::new();
                    collect_scrolled(dialog.upcast_ref(), &mut scrolled);
                    for sw in scrolled {
                        sw.vadjustment().set_value(arg.parse().unwrap_or(0.0));
                    }
                }
            }
            "session-pin" => {
                // session-pin:<pin> — a PIN for this session only (no keyring).
                let result = inner.state.vault.borrow_mut().enable_quick_unlock(arg);
                eprintln!("dev: session pin {result:?}");
            }
            "keyformat" => {
                let format = inner.state.vault.borrow().key_format();
                eprintln!("dev: key format {format:?}");
            }
            "field" => {
                // field:<row title> — print the text of an entry row.
                let found = find_widget(&inner.window.clone().upcast(), &|w| {
                    w.downcast_ref::<adw::EntryRow>()
                        .is_some_and(|row| row.title() == arg)
                });
                match found.and_then(|w| w.downcast::<adw::EntryRow>().ok()) {
                    Some(row) => eprintln!("dev: field {arg} = {:?}", row.text().len()),
                    None => eprintln!("dev: no field {arg}"),
                }
            }
            "type" => {
                // type:<text> — keys as the window would receive them, with
                // the focus on the sidebar (the case that used to fail).
                if let Some(row) = inner.nav_list.row_at_index(0) {
                    row.grab_focus();
                }
                for ch in arg.chars() {
                    let used = inner.type_to_search(
                        gtk::gdk::Key::from_name(ch.to_string())
                            .unwrap_or(gtk::gdk::Key::VoidSymbol),
                        gtk::gdk::ModifierType::empty(),
                    );
                    eprintln!("dev: key {ch:?} used={used}");
                }
            }
            "count" => {
                let n = inner
                    .state
                    .vault
                    .borrow()
                    .list(None)
                    .map(|l| l.len())
                    .unwrap_or(0);
                eprintln!("dev: entries={n} unlocked={}", inner.unlocked());
            }
            "size" => {
                if let Some((w, h)) = arg.split_once('x') {
                    let w = w.parse().unwrap_or(DEFAULT_WIDTH);
                    let h = h.parse().unwrap_or(DEFAULT_HEIGHT);
                    inner.window.set_default_size(w, h);
                }
            }
            "dark" => adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceDark),
            "light" => adw::StyleManager::default().set_color_scheme(adw::ColorScheme::ForceLight),
            "sidebar" => inner.split.set_show_sidebar(arg != "0"),
            "type-note" => {
                // type-note:<text> — insert at the cursor of the notes
                // editor, as typing does (the style rules apply).
                if let Some(view) = find_widget(&inner.window.clone().upcast(), &|w| {
                    w.downcast_ref::<gtk::TextView>()
                        .is_some_and(|v| v.has_css_class("ashy-notes"))
                })
                .and_then(|w| w.downcast::<gtk::TextView>().ok())
                {
                    view.grab_focus();
                    view.buffer().insert_at_cursor(arg);
                } else {
                    eprintln!("dev: no notes editor");
                }
            }
            "note-entry" => {
                // note-entry — a login with a formatted note, first in the list.
                // note-entry:en — the same note in English.
                let note = if arg == "en" {
                    "Home server on **Oracle Cloud**, *always on*.\nSign in: `ssh admin@10.0.0.5`\n\n| Service | Port |\n| --- | --- |\n| PostgreSQL | 5432 |\n| Caddy | 443 |\n\n```\nsudo systemctl restart caddy\n```"
                } else {
                    "Servidor **AshyTV** na *Oracle*.\nAcesso: `ssh root@10.0.0.5`\n\n| Serviço | Porta |\n| --- | --- |\n| PostgreSQL | 5432 |\n| Caddy | 443 |\n\n```\nsudo systemctl restart caddy\n```"
                };
                let added = inner
                    .state
                    .vault
                    .borrow()
                    .add(ashypass_core::db::vault::NewEntry {
                        item_type: None,
                        extra: None,
                        title: if arg == "en" {
                            "Home server".into()
                        } else {
                            "AAA Servidor".into()
                        },
                        username: Some("root".into()),
                        password: "Pw-Long-Enough-123".into(),
                        url: None,
                        notes: Some(note.into()),
                        totp_secret: None,
                        totp_algorithm: None,
                        totp_digits: None,
                        totp_period: None,
                        category: None,
                    });
                if let Err(e) = added {
                    eprintln!("dev: could not add: {e}");
                }
                inner
                    .state
                    .events
                    .emit(crate::events::AppEvent::VaultChanged);
            }
            "folders" => {
                // folders:<n> — n logins, each in its own folder, for lists
                // of folders as long as real ones.
                let count: usize = arg.parse().unwrap_or(40);
                let names = ["Banco", "Casa", "Fórum", "Trabalho", "Projeto"];
                for i in 0..count {
                    let folder = format!("{} {i:02}", names[i % names.len()]);
                    let added =
                        inner
                            .state
                            .vault
                            .borrow()
                            .add(ashypass_core::db::vault::NewEntry {
                                item_type: None,
                                extra: None,
                                title: format!("Site {i:02}"),
                                username: Some("user".into()),
                                password: "Pw-Long-Enough-123".into(),
                                url: None,
                                notes: None,
                                totp_secret: None,
                                totp_algorithm: None,
                                totp_digits: None,
                                totp_period: None,
                                category: Some(folder),
                            });
                    if let Err(e) = added {
                        eprintln!("dev: could not add: {e}");
                    }
                }
                inner
                    .state
                    .events
                    .emit(crate::events::AppEvent::VaultChanged);
            }
            "minw" => {
                // minw:<px> — print every shown widget whose minimum width
                // is above <px> (default: the window's), to find what keeps
                // the window from narrowing.
                fn walk(widget: &gtk::Widget, limit: i32, depth: usize) {
                    if !widget.is_mapped() {
                        return;
                    }
                    let (min, _, _, _) = widget.measure(gtk::Orientation::Horizontal, -1);
                    if min > limit {
                        eprintln!(
                            "dev: minw {:depth$}{} {min} (has {})",
                            "",
                            widget.type_().name(),
                            widget.width()
                        );
                    }
                    let mut child = widget.first_child();
                    while let Some(current) = child {
                        walk(&current, limit, depth + 1);
                        child = current.next_sibling();
                    }
                }
                let limit = arg.parse().unwrap_or(inner.window.width());
                walk(inner.window.upcast_ref(), limit, 0);
            }
            other => log::warn!("unknown dev step: {other}"),
        }
    }

    /// The popover open in the window, if any.
    pub fn open_popover(&self) -> Option<gtk::Popover> {
        find_widget(&self.inner.window.clone().upcast(), &|w| {
            w.downcast_ref::<gtk::Popover>()
                .is_some_and(|p| p.is_visible())
        })
        .and_then(|w| w.downcast::<gtk::Popover>().ok())
    }

    pub fn window(&self) -> adw::ApplicationWindow {
        self.inner.window.clone()
    }

    pub fn state(&self) -> SharedState {
        self.inner.state.clone()
    }
}

#[cfg(debug_assertions)]
fn button_label(widget: &gtk::Widget) -> Option<String> {
    let button = widget.downcast_ref::<gtk::Button>()?;
    if let Some(label) = button.label() {
        return Some(label.to_string());
    }
    let child = button.child()?;
    if let Some(label) = child.downcast_ref::<gtk::Label>() {
        return Some(label.label().to_string());
    }
    if let Some(content) = child.downcast_ref::<adw::ButtonContent>() {
        return Some(content.label().to_string());
    }
    None
}

#[cfg(debug_assertions)]
fn collect_entry_rows(root: &gtk::Widget, title: &str, out: &mut Vec<adw::EntryRow>) {
    if let Some(row) = root.downcast_ref::<adw::EntryRow>() {
        if row.title() == title && row.is_mapped() {
            out.push(row.clone());
        }
    }
    let mut child = root.first_child();
    while let Some(c) = child {
        collect_entry_rows(&c, title, out);
        child = c.next_sibling();
    }
}

#[cfg(debug_assertions)]
fn collect_scrolled(root: &gtk::Widget, out: &mut Vec<gtk::ScrolledWindow>) {
    if let Some(sw) = root.downcast_ref::<gtk::ScrolledWindow>() {
        if sw.is_mapped() {
            out.push(sw.clone());
        }
    }
    let mut child = root.first_child();
    while let Some(c) = child {
        collect_scrolled(&c, out);
        child = c.next_sibling();
    }
}

#[cfg(debug_assertions)]
fn collect_pages(root: &gtk::Widget, out: &mut Vec<adw::PreferencesPage>) {
    if let Some(page) = root.downcast_ref::<adw::PreferencesPage>() {
        out.push(page.clone());
        return;
    }
    let mut child = root.first_child();
    while let Some(c) = child {
        collect_pages(&c, out);
        child = c.next_sibling();
    }
}

#[cfg(debug_assertions)]
fn find_widget(root: &gtk::Widget, test: &dyn Fn(&gtk::Widget) -> bool) -> Option<gtk::Widget> {
    if test(root) && root.is_mapped() {
        return Some(root.clone());
    }
    let mut child = root.first_child();
    while let Some(c) = child {
        if let Some(found) = find_widget(&c, test) {
            return Some(found);
        }
        child = c.next_sibling();
    }
    None
}
