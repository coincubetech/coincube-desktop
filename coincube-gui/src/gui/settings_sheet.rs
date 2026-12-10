//! Unified Settings sheet shell (`docs/design/unified-settings/README.md`).
//!
//! One 1040px floating frame shared across every Settings area (Cube, Spark,
//! Vault, Connect, This device), drawn over the retained Launcher or Cube with
//! `gui::compose_overlay`. Each area renders an empty placeholder under its
//! section heading until the area-migration pieces fill them in.

use std::collections::HashMap;

use coincube_ui::{
    locale::{copy as localized_copy, Text as CopyText},
    theme,
    widget::Element,
};
use iced::{advanced::widget::Id, widget::container};

use crate::app::{
    state::preferences::Section as PreferencesSection, view::connect::ConnectSheetSection,
};
use crate::chain::ChainId;
use crate::gui::OverlayOrigin;

pub const SHEET_ID: &str = "tenshu.settings.sheet";
pub const HEADER_ID: &str = "tenshu.settings.header";
pub const TOGGLE_ID: &str = "tenshu.settings.toggle";
pub const TOGGLE_DIVIDER_ID: &str = "tenshu.settings.toggle.divider";
pub const CLOSE_ID: &str = "tenshu.settings.close";
pub const MENU_ID: &str = "tenshu.settings.menu";
pub const CONTENT_ID: &str = "tenshu.settings.content";
pub const CONTENT_INNER_ID: &str = "tenshu.settings.content.inner";
pub const CONTENT_SCROLL_ID: &str = "tenshu.settings.content-scroll";

pub const HEADER_HEIGHT: f32 = 88.0;
pub const HEADER_PADDING_LEFT: f32 = 28.0;
pub const HEADER_PADDING_RIGHT: f32 = 24.0;
pub const TITLE_SIZE: f32 = 26.0;
pub const TITLE_LINE_HEIGHT: f32 = 1.25;
pub const SUBTITLE_SIZE: f32 = 13.0;
pub const SUBTITLE_GAP: f32 = 2.0;
pub const TOGGLE_INSET: f32 = 2.0;
pub const TOGGLE_ITEM_HEIGHT: f32 = 30.0;
pub const TOGGLE_TEXT_SIZE: f32 = 13.0;
pub const CLOSE_HEIGHT: f32 = 36.0;
pub const CLOSE_ICON_SIZE: f32 = 16.0;
pub const MENU_WIDTH: f32 = 232.0;
pub const MENU_PADDING_Y: f32 = 16.0;
pub const MENU_PADDING_X: f32 = 12.0;
pub const CONTENT_PADDING_TOP: f32 = 28.0;
pub const CONTENT_PADDING_X: f32 = 40.0;
pub const CONTENT_PADDING_BOTTOM: f32 = 40.0;
pub const CONTENT_MAX_WIDTH: f32 = 700.0;
pub const SECTION_TITLE_SIZE: f32 = 20.0;
pub const SECTION_TITLE_LINE_HEIGHT: f32 = 1.3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingsArea {
    Cube,
    Spark,
    Vault,
    Connect,
    ThisDevice,
}

impl SettingsArea {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cube => "Cube",
            Self::Spark => "Spark",
            Self::Vault => "Vault",
            Self::Connect => "Connect",
            Self::ThisDevice => CopyText::ThisDevice.get(),
        }
    }

    pub const fn toggle_id(self) -> &'static str {
        match self {
            Self::Cube => "tenshu.settings.area.cube",
            Self::Spark => "tenshu.settings.area.spark",
            Self::Vault => "tenshu.settings.area.vault",
            Self::Connect => "tenshu.settings.area.connect",
            Self::ThisDevice => "tenshu.settings.area.device",
        }
    }

    pub const fn is_available_in(self, in_cube: bool) -> bool {
        in_cube || matches!(self, Self::Connect | Self::ThisDevice)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleItem {
    Area(SettingsArea),
    Divider,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum CubeSection {
    #[default]
    DisplayAppearance,
    BackupProtection,
    PaymentChecks,
    AiAccess,
    DataExports,
    Members,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SparkSection {
    #[default]
    BalancesConversion,
    LightningAddress,
    Connections,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum VaultSection {
    #[default]
    WalletSigners,
    Node,
    Mobile,
    Connections,
    DataExports,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSection {
    Cube(CubeSection),
    Spark(SparkSection),
    Vault(VaultSection),
    Connect(ConnectSheetSection),
    ThisDevice(PreferencesSection),
}

impl SettingsSection {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cube(CubeSection::DisplayAppearance) => localized_copy("Display & appearance"),
            Self::Cube(CubeSection::BackupProtection) => localized_copy("Backup & protection"),
            Self::Cube(CubeSection::PaymentChecks) => localized_copy("Payment checks"),
            Self::Cube(CubeSection::AiAccess) => localized_copy("AI access"),
            Self::Cube(CubeSection::DataExports) => localized_copy("Data & exports"),
            Self::Cube(CubeSection::Members) => localized_copy("Members"),
            Self::Spark(SparkSection::BalancesConversion) => {
                localized_copy("Balances & conversion")
            }
            Self::Spark(SparkSection::LightningAddress) => localized_copy("Lightning address"),
            Self::Spark(SparkSection::Connections) => localized_copy("Connections"),
            Self::Vault(VaultSection::WalletSigners) => localized_copy("Wallet & signers"),
            Self::Vault(VaultSection::Node) => localized_copy("Node"),
            Self::Vault(VaultSection::Mobile) => localized_copy("Mobile"),
            Self::Vault(VaultSection::Connections) => localized_copy("Connections"),
            Self::Vault(VaultSection::DataExports) => localized_copy("Data & exports"),
            Self::Connect(ConnectSheetSection::Account) => localized_copy("Account"),
            Self::Connect(ConnectSheetSection::PlanBilling) => localized_copy("Plan & billing"),
            Self::Connect(ConnectSheetSection::Contacts) => localized_copy("Contacts"),
            Self::Connect(ConnectSheetSection::DevicesSecurity) => {
                localized_copy("Devices & security")
            }
            Self::Connect(ConnectSheetSection::Duress) => localized_copy("Duress mode"),
            Self::Connect(ConnectSheetSection::RecoveryServices) => {
                localized_copy("Recovery services")
            }
            Self::ThisDevice(section) => section.label(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsTarget {
    Launcher,
    Cube { chain: ChainId, cube_id: String },
}

impl SettingsTarget {
    pub const fn in_cube(&self) -> bool {
        matches!(self, Self::Cube { .. })
    }
}

#[derive(Debug, Default, Clone)]
pub struct SettingsMemory {
    launcher: Option<SettingsArea>,
    cubes: HashMap<(ChainId, String), SettingsArea>,
}

impl SettingsMemory {
    pub fn area_for_launcher(&self) -> SettingsArea {
        let _ = self.launcher;
        SettingsArea::Connect
    }

    pub fn area_for_cube(&self, chain: ChainId, cube_id: &str) -> SettingsArea {
        let _ = (&self.cubes, chain, cube_id);
        SettingsArea::ThisDevice
    }

    pub fn remember(&mut self, _target: &SettingsTarget, _area: SettingsArea) {}

    pub fn clear_cubes(&mut self) {
        self.cubes.clear();
    }
}

#[derive(Debug, Clone)]
pub struct SettingsSheet {
    pub origin: OverlayOrigin,
    pub target: SettingsTarget,
    pub area: SettingsArea,
    cube_section: CubeSection,
    spark_section: SparkSection,
    vault_section: VaultSection,
    connect_section: ConnectSheetSection,
    device_section: PreferencesSection,
}

impl SettingsSheet {
    pub fn new(origin: OverlayOrigin, target: SettingsTarget, area: SettingsArea) -> Self {
        Self {
            origin,
            target,
            area,
            cube_section: CubeSection::default(),
            spark_section: SparkSection::default(),
            vault_section: VaultSection::default(),
            connect_section: ConnectSheetSection::Account,
            device_section: PreferencesSection::default(),
        }
    }

    pub fn select_area(&mut self, _area: SettingsArea) {}

    pub fn select_section(&mut self, _section: SettingsSection) {}

    pub fn current_section(&self, _model: &ViewModel<'_>) -> SettingsSection {
        let _ = (
            self.cube_section,
            self.spark_section,
            self.vault_section,
            self.connect_section,
            self.device_section,
        );
        SettingsSection::Cube(CubeSection::DisplayAppearance)
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ViewModel<'a> {
    pub in_cube: bool,
    pub ai_access_enabled: bool,
    pub vault_has_mobile: bool,
    pub show_duress: bool,
    pub connect_email: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    FocusAction(Id),
    SelectArea(SettingsArea),
    SelectSection(SettingsSection),
    Close,
}

pub fn toggle_items(_in_cube: bool) -> &'static [ToggleItem] {
    &[]
}

pub fn sheet_style(_theme: &theme::Theme) -> container::Style {
    container::Style::default()
}

pub fn view<'a>(_sheet: &'a SettingsSheet, _model: ViewModel<'a>) -> Element<'a, Message> {
    let _ = (
        SHEET_ID,
        HEADER_ID,
        TOGGLE_ID,
        TOGGLE_DIVIDER_ID,
        CLOSE_ID,
        MENU_ID,
        CONTENT_ID,
        CONTENT_INNER_ID,
        CONTENT_SCROLL_ID,
        HEADER_HEIGHT,
        HEADER_PADDING_LEFT,
        HEADER_PADDING_RIGHT,
        TITLE_SIZE,
        TITLE_LINE_HEIGHT,
        SUBTITLE_SIZE,
        SUBTITLE_GAP,
        TOGGLE_INSET,
        TOGGLE_ITEM_HEIGHT,
        TOGGLE_TEXT_SIZE,
        CLOSE_HEIGHT,
        CLOSE_ICON_SIZE,
        MENU_WIDTH,
        MENU_PADDING_Y,
        MENU_PADDING_X,
        CONTENT_PADDING_TOP,
        CONTENT_PADDING_X,
        CONTENT_PADDING_BOTTOM,
        CONTENT_MAX_WIDTH,
        SECTION_TITLE_SIZE,
        SECTION_TITLE_LINE_HEIGHT,
    );
    iced::widget::Space::new().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{
        self,
        settings::global::GlobalSettings,
        state::preferences::PreferencesOwner,
        view::shared::landing::capture::{self, Inspection},
    };
    use crate::dir::CoincubeDirectory;
    use crate::gui::{
        cache::GlobalCache, ignored_shell_key, pane, tab, worldview, Config, Key,
        Message as GuiMessage, ZoomState, GUI,
    };
    use crate::home;
    use iced::{event, keyboard, widget::pane_grid, Event, Rectangle};

    fn with_gui_env(name: &str, run: impl FnOnce(&std::path::Path) + Send + 'static) {
        let label = name.to_owned();
        let result = std::thread::Builder::new()
            .name(label.clone())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let _guard = app::session::test_guard();
                app::session::close();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir()
                    .join(format!("settings-sheet-{label}-{}", uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&path).unwrap();
                run(&path);
                app::session::close();
                std::fs::remove_dir_all(&path).ok();
            })
            .unwrap()
            .join();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    fn launcher_gui(path: &std::path::Path) -> GUI {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let receipt = GlobalSettings::load_or_initialize_preferences(&root);
        let (mut home, startup) = home::Home::new_for_chain(root.clone(), None);
        drop(startup);
        drop(home.update(home::Message::Checked {
            for_chain: ChainId::Bitcoin,
            res: Ok(home::State::NoCube { create_cube: false }),
        }));
        for _ in crate::hw_advisory::ADVISORIES {
            drop(home.update(home::Message::View(
                home::ViewMessage::DismissAdvisoryNotice,
            )));
        }
        let pane = pane::Pane::new_with_tab(tab::State::Home(home));
        let (panes, focus) = pane_grid::State::new(pane);
        GUI {
            panes,
            focus: Some(focus),
            config: Config::new(root.clone(), None),
            window_id: None,
            window_init: None,
            window_config: None,
            global_cache: GlobalCache::default(),
            theme_mode: Default::default(),
            system_theme: None,
            system_reduces_motion: None,
            preferences_sheet: None,
            connect_sheet: None,
            settings_sheet: None,
            settings_memory: SettingsMemory::default(),
            preferences: PreferencesOwner::new(GlobalSettings::path(&root), &receipt),
            zoom: ZoomState::default(),
            worldview_sharing: worldview::Sharing::default(),
        }
    }

    fn cube_gui(path: &std::path::Path, cube_id: &str, cube_name: &str) -> GUI {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let receipt = GlobalSettings::load_or_initialize_preferences(&root);
        let settings = app::settings::CubeSettings::new_with_raw_id(
            cube_id.to_owned(),
            cube_name.to_owned(),
            ChainId::Bitcoin,
        );
        let (mut app, _) = app::shell_tests::bitcoin_app_with_settings(path, settings);
        app.cache_mut().cube_name = cube_name.to_owned();
        let pane = pane::Pane::new_with_tab(tab::State::App(app));
        let (panes, focus) = pane_grid::State::new(pane);
        GUI {
            panes,
            focus: Some(focus),
            config: Config::new(root.clone(), None),
            window_id: None,
            window_init: None,
            window_config: None,
            global_cache: GlobalCache::default(),
            theme_mode: Default::default(),
            system_theme: None,
            system_reduces_motion: None,
            preferences_sheet: None,
            connect_sheet: None,
            settings_sheet: None,
            settings_memory: SettingsMemory::default(),
            preferences: PreferencesOwner::new(GlobalSettings::path(&root), &receipt),
            zoom: ZoomState::default(),
            worldview_sharing: worldview::Sharing::default(),
        }
    }

    fn inspect_gui(scenario: &str, gui: &GUI) -> Inspection {
        capture::inspect_filled(
            scenario,
            gui.view(),
            (1440, 900),
            "dark",
            theme::Theme::dark(),
        )
    }

    fn inside(outer: Rectangle, inner: Rectangle) -> bool {
        inner.x >= outer.x - 0.5
            && inner.y >= outer.y - 0.5
            && inner.x + inner.width <= outer.x + outer.width + 0.5
            && inner.y + inner.height <= outer.y + outer.height + 0.5
    }

    /// Reads the laid-out toggle sequence in left-to-right `x` order from the
    /// rendered widget tree: visible word labels and `"|"` for each divider.
    fn rendered_toggle_sequence(inspection: &Inspection) -> Vec<String> {
        let toggles = inspection.containers_with(Id::new(TOGGLE_ID));
        assert_eq!(toggles.len(), 1, "expected one toggle container");
        let toggle_bounds = toggles[0];

        let mut tokens: Vec<(f32, String)> = inspection
            .text
            .iter()
            .filter(|(text, bounds)| {
                inside(toggle_bounds, *bounds) && text.chars().any(char::is_alphabetic)
            })
            .map(|(text, bounds)| (bounds.x, text.clone()))
            .collect();

        for divider in inspection.containers_with(Id::new(TOGGLE_DIVIDER_ID)) {
            assert!(
                inside(toggle_bounds, divider),
                "toggle divider {divider:?} must sit inside toggle {toggle_bounds:?}"
            );
            assert!(
                (divider.width - 1.0).abs() < 0.01 && (divider.height - 20.0).abs() < 0.01,
                "toggle divider must be 1x20 px, got {divider:?}"
            );
            tokens.push((divider.x, "|".to_owned()));
        }

        tokens.sort_by(|a, b| a.0.total_cmp(&b.0));
        tokens.into_iter().map(|(_, label)| label).collect()
    }

    #[test]
    fn toggle_in_cube_reads_cube_spark_vault_divider_connect_this_device() {
        assert_eq!(
            toggle_items(true),
            &[
                ToggleItem::Area(SettingsArea::Cube),
                ToggleItem::Area(SettingsArea::Spark),
                ToggleItem::Area(SettingsArea::Vault),
                ToggleItem::Divider,
                ToggleItem::Area(SettingsArea::Connect),
                ToggleItem::Area(SettingsArea::ThisDevice),
            ]
        );

        with_gui_env("toggle-in-cube", |path| {
            let mut gui = cube_gui(path, "cube-toggle", "Everyday");
            drop(gui.open_settings_sheet_for_test());
            let shown = inspect_gui("settings-toggle-in-cube", &gui);
            assert_eq!(
                rendered_toggle_sequence(&shown),
                vec!["Cube", "Spark", "Vault", "|", "Connect", "This device"]
            );

            for area in [
                SettingsArea::Cube,
                SettingsArea::Spark,
                SettingsArea::Vault,
                SettingsArea::Connect,
                SettingsArea::ThisDevice,
            ] {
                let (_, bounds) = shown
                    .focus
                    .iter()
                    .find(|(id, _)| *id == Id::new(area.toggle_id()))
                    .unwrap_or_else(|| panic!("missing focusable toggle item for {area:?}"));
                assert!(
                    (bounds.height - TOGGLE_ITEM_HEIGHT).abs() < 0.01,
                    "{area:?} toggle button height must be 30px, got {bounds:?}"
                );
            }
        });
    }

    #[test]
    fn toggle_in_launcher_reads_connect_and_this_device() {
        assert_eq!(
            toggle_items(false),
            &[
                ToggleItem::Area(SettingsArea::Connect),
                ToggleItem::Area(SettingsArea::ThisDevice),
            ]
        );

        with_gui_env("toggle-in-launcher", |path| {
            let mut gui = launcher_gui(path);
            drop(gui.open_settings_sheet_for_test());
            let shown = inspect_gui("settings-toggle-in-launcher", &gui);
            assert_eq!(
                rendered_toggle_sequence(&shown),
                vec!["Connect", "This device"]
            );
            assert!(
                shown
                    .containers_with(Id::new(TOGGLE_DIVIDER_ID))
                    .is_empty(),
                "launcher toggle must have no divider"
            );
            for absent in [
                SettingsArea::Cube,
                SettingsArea::Spark,
                SettingsArea::Vault,
            ] {
                assert!(
                    !shown.has_focus(Id::new(absent.toggle_id())),
                    "launcher toggle must not expose {absent:?}"
                );
            }
        });
    }

    #[test]
    fn toggle_never_shows_a_cube_name() {
        with_gui_env("toggle-no-cube-name", |path| {
            for (cube_id, cube_name) in [
                ("cube-everyday", "Everyday"),
                ("cube-household", "Household 2024"),
            ] {
                let mut gui = cube_gui(path, cube_id, cube_name);
                drop(gui.open_settings_sheet_for_test());
                for area in [
                    SettingsArea::Cube,
                    SettingsArea::Spark,
                    SettingsArea::Vault,
                    SettingsArea::Connect,
                    SettingsArea::ThisDevice,
                ] {
                    drop(gui.update(GuiMessage::SettingsSheet(Message::SelectArea(area))));
                    let shown = inspect_gui("settings-no-cube-name", &gui);
                    let toggle_bounds = shown.containers_with(Id::new(TOGGLE_ID))[0];
                    for (text, bounds) in &shown.text {
                        if inside(toggle_bounds, *bounds) {
                            assert!(
                                !text.contains(cube_name),
                                "toggle text {text:?} must never show Cube name {cube_name:?}"
                            );
                        }
                    }
                    let sheet_bounds = shown.containers_with(Id::new(SHEET_ID))[0];
                    for (text, bounds) in &shown.text {
                        if inside(sheet_bounds, *bounds) {
                            assert!(
                                !text.contains(cube_name),
                                "sheet text {text:?} must not leak Cube name {cube_name:?}"
                            );
                        }
                    }
                }
            }
        });
    }

    #[test]
    fn first_open_is_cube_in_a_cube_and_this_device_in_the_launcher() {
        with_gui_env("first-open-defaults", |path| {
            let mut launcher = launcher_gui(path);
            drop(launcher.open_settings_sheet_for_test());
            assert_eq!(
                launcher.settings_sheet.as_ref().map(|sheet| sheet.area),
                Some(SettingsArea::ThisDevice)
            );
            let launcher_shown = inspect_gui("first-open-launcher", &launcher);
            assert!(launcher_shown.contains("Settings"));
            assert!(launcher_shown.contains(
                "These settings apply to this device, not to any Cube or account."
            ));
            assert!(launcher_shown.contains("Appearance"));

            let mut cube = cube_gui(path, "cube-first-open", "Everyday");
            drop(cube.open_settings_sheet_for_test());
            assert_eq!(
                cube.settings_sheet.as_ref().map(|sheet| sheet.area),
                Some(SettingsArea::Cube)
            );
            let cube_shown = inspect_gui("first-open-cube", &cube);
            assert!(cube_shown.contains("Settings"));
            assert!(cube_shown.contains("Settings for this Cube."));
            assert!(cube_shown.contains("Display & appearance"));
        });
    }

    #[test]
    fn last_area_is_remembered_per_launcher_and_per_cube() {
        with_gui_env("remember-per-launcher-and-cube", |path| {
            let mut gui = launcher_gui(path);
            let pane_id = gui.focus.unwrap();

            // 1. Launcher defaults to This device, then remembers Connect.
            drop(gui.open_settings_sheet_for_test());
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::ThisDevice);
            drop(gui.update(GuiMessage::SettingsSheet(Message::SelectArea(
                SettingsArea::Connect,
            ))));
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::Connect);
            drop(gui.update(GuiMessage::SettingsSheet(Message::Close)));
            assert!(gui.settings_sheet.is_none());

            drop(gui.open_settings_sheet_for_test());
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::Connect);
            drop(gui.update(GuiMessage::SettingsSheet(Message::Close)));

            // 2. Opening Cube A starts on Cube (independent of Launcher) and remembers Spark.
            let settings_a = app::settings::CubeSettings::new_with_raw_id(
                "cube-alpha".into(),
                "Alpha".into(),
                ChainId::Bitcoin,
            );
            let (app_a, _) = app::shell_tests::bitcoin_app_with_settings(path, settings_a.clone());
            gui.panes.get_mut(pane_id).unwrap().tabs[0].state = tab::State::App(app_a);

            drop(gui.open_settings_sheet_for_test());
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::Cube);
            drop(gui.update(GuiMessage::SettingsSheet(Message::SelectArea(
                SettingsArea::Spark,
            ))));
            drop(gui.update(GuiMessage::SettingsSheet(Message::Close)));

            drop(gui.open_settings_sheet_for_test());
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::Spark);
            drop(gui.update(GuiMessage::SettingsSheet(Message::Close)));

            // 3. Opening Cube B starts on Cube (independent of Cube A & Launcher) and remembers Vault.
            let settings_b = app::settings::CubeSettings::new_with_raw_id(
                "cube-beta".into(),
                "Beta".into(),
                ChainId::Bitcoin,
            );
            let (app_b, _) = app::shell_tests::bitcoin_app_with_settings(path, settings_b);
            gui.panes.get_mut(pane_id).unwrap().tabs[0].state = tab::State::App(app_b);

            drop(gui.open_settings_sheet_for_test());
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::Cube);
            drop(gui.update(GuiMessage::SettingsSheet(Message::SelectArea(
                SettingsArea::Vault,
            ))));
            drop(gui.update(GuiMessage::SettingsSheet(Message::Close)));

            drop(gui.open_settings_sheet_for_test());
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::Vault);
            drop(gui.update(GuiMessage::SettingsSheet(Message::Close)));

            // 4. Returning to Cube A still remembers Spark; returning to Launcher still remembers Connect.
            let (app_a_again, _) = app::shell_tests::bitcoin_app_with_settings(path, settings_a);
            gui.panes.get_mut(pane_id).unwrap().tabs[0].state = tab::State::App(app_a_again);
            drop(gui.open_settings_sheet_for_test());
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::Spark);
            drop(gui.update(GuiMessage::SettingsSheet(Message::Close)));

            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            drop(gui.update(GuiMessage::Pane(
                pane_id,
                pane::Message::tab(tab_id, tab::Message::LockCubeToLauncher),
            )));
            drop(gui.open_settings_sheet_for_test());
            assert_eq!(gui.settings_sheet.as_ref().unwrap().area, SettingsArea::Connect);
        });
    }

    #[test]
    fn escape_closes_the_sheet() {
        let escape_event = Event::Keyboard(keyboard::Event::KeyPressed {
            key: keyboard::Key::Named(keyboard::key::Named::Escape),
            modified_key: keyboard::Key::Named(keyboard::key::Named::Escape),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Escape),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
            repeat: false,
        });
        let shell_key =
            ignored_shell_key(&escape_event, event::Status::Ignored).expect("shell Escape key");
        assert_eq!(shell_key, Key::Escape);

        with_gui_env("escape-closes", |path| {
            // Escape closes in the Launcher.
            let mut launcher = launcher_gui(path);
            drop(launcher.open_settings_sheet_for_test());
            assert!(launcher.settings_sheet.is_some());
            assert_eq!(
                inspect_gui("launcher-before-esc", &launcher)
                    .containers_with(Id::new(SHEET_ID))
                    .len(),
                1
            );
            drop(launcher.update(GuiMessage::KeyPressed(Key::Escape)));
            assert!(launcher.settings_sheet.is_none());
            assert!(
                inspect_gui("launcher-after-esc", &launcher)
                    .containers_with(Id::new(SHEET_ID))
                    .is_empty()
            );

            // Escape and Close both close inside a Cube.
            let mut cube = cube_gui(path, "cube-escape", "Everyday");
            drop(cube.open_settings_sheet_for_test());
            assert!(cube.settings_sheet.is_some());
            drop(cube.update(GuiMessage::KeyPressed(Key::Escape)));
            assert!(cube.settings_sheet.is_none());

            drop(cube.open_settings_sheet_for_test());
            assert!(cube.settings_sheet.is_some());
            drop(cube.update(GuiMessage::SettingsSheet(Message::Close)));
            assert!(cube.settings_sheet.is_none());
        });
    }

    #[test]
    fn one_frame_holds_across_every_area_without_moving() {
        for theme in [theme::Theme::dark(), theme::Theme::light()] {
            let style = sheet_style(&theme);
            assert_eq!(style.border.width, 0.0);
            assert_eq!(style.border.radius, 12.0.into());
            assert!(style.shadow.color.a > 0.0 && style.shadow.blur_radius > 0.0);
        }

        with_gui_env("one-frame-invariance", |path| {
            let mut gui = cube_gui(path, "cube-frame", "Everyday");
            drop(gui.open_settings_sheet_for_test());

            #[derive(Debug, PartialEq)]
            struct FrameGeometry {
                sheet: Rectangle,
                header: Rectangle,
                title: Rectangle,
                close: Rectangle,
                menu: Rectangle,
                first_menu_item_y: f32,
                first_menu_item_height: f32,
                menu_item_gap: f32,
                content: Rectangle,
                content_inner_x: f32,
                content_inner_y: f32,
                section_title_x: f32,
                section_title_y: f32,
            }

            let measure = |area: SettingsArea, gui: &mut GUI| -> FrameGeometry {
                drop(gui.update(GuiMessage::SettingsSheet(Message::SelectArea(area))));
                let section = gui
                    .settings_sheet
                    .as_ref()
                    .unwrap()
                    .current_section(&gui.settings_sheet_view_model());
                let shown = inspect_gui("one-frame-area", gui);
                let sheet = shown.containers_with(Id::new(SHEET_ID))[0];
                let header = shown.containers_with(Id::new(HEADER_ID))[0];
                let menu = shown.containers_with(Id::new(MENU_ID))[0];
                let content = shown.containers_with(Id::new(CONTENT_ID))[0];
                let content_inner = shown.containers_with(Id::new(CONTENT_INNER_ID))[0];
                let (_, close) = shown
                    .focus
                    .iter()
                    .find(|(id, _)| *id == Id::new(CLOSE_ID))
                    .unwrap()
                    .clone();
                let title = shown
                    .text
                    .iter()
                    .find(|(value, bounds)| value == "Settings" && inside(header, *bounds))
                    .unwrap()
                    .1;
                let mut menu_items: Vec<Rectangle> = shown
                    .focus
                    .iter()
                    .filter(|(_, bounds)| inside(menu, *bounds))
                    .map(|(_, bounds)| *bounds)
                    .collect();
                menu_items.sort_by(|a, b| a.y.total_cmp(&b.y));
                assert!(
                    menu_items.len() >= 2,
                    "{area:?} should have at least 2 left-menu items"
                );
                let section_title = shown
                    .text
                    .iter()
                    .find(|(value, bounds)| {
                        value == section.label() && inside(content_inner, *bounds)
                    })
                    .unwrap()
                    .1;

                assert_eq!((sheet.width, sheet.y), (1040.0, 28.0));
                assert_eq!(sheet.height, 900.0 - 56.0);
                assert_eq!(header.height, HEADER_HEIGHT);
                assert_eq!(close.height, CLOSE_HEIGHT);
                assert_eq!(menu.width, MENU_WIDTH);
                assert!(content_inner.width <= CONTENT_MAX_WIDTH);
                assert_eq!(content_inner.x - content.x, CONTENT_PADDING_X);
                assert_eq!(content_inner.y - content.y, CONTENT_PADDING_TOP);

                FrameGeometry {
                    sheet,
                    header,
                    title,
                    close,
                    menu,
                    first_menu_item_y: menu_items[0].y,
                    first_menu_item_height: menu_items[0].height,
                    menu_item_gap: menu_items[1].y - (menu_items[0].y + menu_items[0].height),
                    content,
                    content_inner_x: content_inner.x,
                    content_inner_y: content_inner.y,
                    section_title_x: section_title.x,
                    section_title_y: section_title.y,
                }
            };

            let cube_frame = measure(SettingsArea::Cube, &mut gui);
            assert_eq!(cube_frame.first_menu_item_height, 40.0);
            assert_eq!(cube_frame.menu_item_gap, 6.0);

            for area in [
                SettingsArea::Spark,
                SettingsArea::Vault,
                SettingsArea::Connect,
                SettingsArea::ThisDevice,
            ] {
                let frame = measure(area, &mut gui);
                assert_eq!(
                    frame, cube_frame,
                    "switching to {area:?} must not move any part of the Settings frame"
                );
            }
        });
    }
}
