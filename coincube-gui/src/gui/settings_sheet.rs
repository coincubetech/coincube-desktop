//! The unified Settings sheet: one frame shared by every area.
//!
//! Geometry follows "One frame for every area" in
//! `docs/design/unified-settings/README.md`. Every area is drawn by the same
//! [`view`], so switching areas cannot move the header, the toggle, the
//! section menu or the content column.

use std::collections::HashMap;

use coincube_ui::locale::copy as localized_copy;
use coincube_ui::{
    component::design::{nav_list, segment, text as design_text, ActionButton, ActionKind},
    font,
    icon::{
        activity_icon, arrow_left_right_icon, check_circle_icon, circle_half_icon, code_slash_icon,
        credit_card_icon, cross_icon, cube_outline_icon, display_icon, eye_outline_icon,
        file_earmark_icon, laptop_icon, lightning_outline_icon, network_icon, people_icon,
        person_outline_icon, phone_icon, plug_icon, shield_check_icon, spark_icon, tooltip_icon,
        vault_icon, wallet_icon,
    },
    theme,
    widget::{action::Action as FocusableAction, Column, ColumnExt, Element, Row, Text},
};
use iced::{advanced::widget::Id, widget::container, Alignment, Length};

use crate::app::{
    state::{
        connect::{ConnectAccountPanel, ConnectFlowStep},
        preferences::{PreferencesPageState, Section as PreferencesSection},
    },
    view::{
        connect::{connect_area_content, ConnectSheetMessage, ConnectSheetSection},
        preferences as preferences_view,
    },
    ConnectionStatus,
};

use super::OverlayOrigin;

pub const CONTENT_SCROLL_ID: &str = "tenshu.settings.content-scroll";
pub const CLOSE_ID: &str = "tenshu.settings.close";
pub const VAULT_SETUP_ID: &str = "tenshu.settings.vault.setup";

/// "One frame for every area" (README): the values every area shares.
mod frame {
    pub const RULE_WIDTH: f32 = 1.0;
    pub const HEADER_HEIGHT: f32 = 88.0;
    pub const HEADER_PADDING_LEFT: f32 = 28.0;
    pub const HEADER_PADDING_RIGHT: f32 = 24.0;
    pub const TITLE_SIZE: f32 = 26.0;
    pub const TITLE_LINE_HEIGHT: f32 = 1.25;
    pub const LINE_SIZE: f32 = 13.0;
    pub const LINE_GAP: f32 = 2.0;
    pub const TOGGLE_INSET: f32 = 2.0;
    pub const TOGGLE_ITEM_HEIGHT: f32 = 30.0;
    pub const TOGGLE_TEXT_SIZE: f32 = 13.0;
    pub const CLOSE_HEIGHT: f32 = 36.0;
    pub const CLOSE_TEXT_SIZE: f32 = 14.0;
    pub const CLOSE_ICON_SIZE: f32 = 16.0;
    pub const MENU_WIDTH: f32 = 232.0;
    pub const MENU_PADDING: [f32; 2] = [16.0, 12.0];
    pub const CONTENT_PADDING_TOP: f32 = 28.0;
    pub const CONTENT_PADDING_SIDES: f32 = 40.0;
    pub const CONTENT_PADDING_BOTTOM: f32 = 40.0;
    pub const CONTENT_MAX_WIDTH: f32 = 700.0;
    pub const SECTION_TITLE_SIZE: f32 = 20.0;
    pub const SECTION_TITLE_LINE_HEIGHT: f32 = 1.3;
}

/// One area of the toggle. Labels never carry a Cube name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Area {
    Cube,
    Spark,
    Vault,
    Connect,
    ThisDevice,
}

impl Area {
    pub fn label(self) -> &'static str {
        match self {
            Area::Cube => "Cube",
            Area::Spark => "Spark",
            Area::Vault => "Vault",
            Area::Connect => "Connect",
            Area::ThisDevice => "This device",
        }
    }

    fn action_id(self) -> &'static str {
        match self {
            Area::Cube => "tenshu.settings.area.cube",
            Area::Spark => "tenshu.settings.area.spark",
            Area::Vault => "tenshu.settings.area.vault",
            Area::Connect => "tenshu.settings.area.connect",
            Area::ThisDevice => "tenshu.settings.area.this-device",
        }
    }

    fn icon<'a>(self) -> Text<'a> {
        match self {
            Area::Cube => cube_outline_icon(),
            Area::Spark => spark_icon(),
            Area::Vault => vault_icon(),
            Area::Connect => person_outline_icon(),
            Area::ThisDevice => display_icon(),
        }
    }

    /// The line under the title.
    fn description(self) -> &'static str {
        match self {
            Area::Cube => "These settings apply to this Cube.",
            Area::Spark => "These settings apply to this Cube's Spark wallet.",
            Area::Vault => "These settings apply to this Cube's Vault.",
            Area::Connect => "These settings apply to your COINCUBE | Connect account.",
            Area::ThisDevice => "These settings apply to this device, not to any Cube or account.",
        }
    }

    /// The left section menu of this area, in the design's order.
    pub fn sections(self) -> &'static [Section] {
        match self {
            Area::Cube => &[
                Section::DisplayAppearance,
                Section::BackupProtection,
                Section::PaymentChecks,
                Section::DataExports,
            ],
            Area::Spark => &[
                Section::BalancesConversion,
                Section::LightningAddress,
                Section::SparkConnections,
            ],
            Area::Vault => &[
                Section::WalletSigners,
                Section::Node,
                Section::VaultConnections,
                Section::VaultDataExports,
            ],
            Area::Connect => &[
                Section::Account,
                Section::PlanBilling,
                Section::Contacts,
                Section::DevicesSecurity,
                Section::RecoveryServices,
            ],
            Area::ThisDevice => &[
                Section::Appearance,
                Section::Launcher,
                Section::BalancesMotion,
                Section::Developer,
                Section::Diagnostics,
                Section::About,
            ],
        }
    }

    pub fn first_section(self) -> Section {
        self.sections()[0]
    }

    /// Whether this area draws a Cube-owned settings page (`Cube`, `Spark`, or `Vault`).
    pub fn is_cube_area(self) -> bool {
        matches!(self, Area::Cube | Area::Spark | Area::Vault)
    }

    /// The visible left-menu sections for this area, accounting for per-Cube
    /// capabilities (AI access, Members, Vault Mobile key) and the Connect
    /// Duress gate.
    pub fn sections_for_capabilities(
        self,
        show_duress: bool,
        capabilities: CubeCapabilities,
    ) -> Vec<Section> {
        match self {
            Area::Cube => {
                let mut sections = vec![
                    Section::DisplayAppearance,
                    Section::BackupProtection,
                    Section::PaymentChecks,
                ];
                if capabilities.ai_access_enabled {
                    sections.push(Section::AiAccess);
                }
                sections.push(Section::DataExports);
                if capabilities.members_enabled {
                    sections.push(Section::Members);
                }
                sections
            }
            Area::Spark => self.sections().to_vec(),
            Area::Vault => {
                let mut sections = vec![Section::WalletSigners, Section::Node];
                if capabilities.has_vault && capabilities.has_mobile_key {
                    sections.push(Section::Mobile);
                }
                sections.push(Section::VaultConnections);
                sections.push(Section::VaultDataExports);
                sections
            }
            Area::Connect => self.sections_for(show_duress),
            Area::ThisDevice => self.sections().to_vec(),
        }
    }

    /// The visible left-menu sections for this area, including Duress mode in
    /// Connect only when the account gate admits it.
    pub fn sections_for(self, show_duress: bool) -> Vec<Section> {
        if self == Area::Connect && show_duress {
            vec![
                Section::Account,
                Section::PlanBilling,
                Section::Contacts,
                Section::DevicesSecurity,
                Section::Duress,
                Section::RecoveryServices,
            ]
        } else {
            self.sections().to_vec()
        }
    }
}

/// Per-Cube capabilities that shape which areas and sections Settings shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CubeCapabilities {
    /// Whether this Cube's chain supports Spark (false on Testnet4, Signet,
    /// and Bitcoin Blake2b).
    pub spark_available: bool,
    /// Whether this Cube has a Vault (or imported Bitcoin Vault).
    pub has_vault: bool,
    /// Whether this Cube's Vault can pair COINCUBE Mobile.
    pub has_mobile_key: bool,
    /// Whether AI access is enabled on this Cube (flag or Connect grant).
    pub ai_access_enabled: bool,
    /// Whether Cube members UI is enabled.
    pub members_enabled: bool,
}

impl Default for CubeCapabilities {
    fn default() -> Self {
        Self {
            spark_available: true,
            has_vault: true,
            has_mobile_key: true,
            ai_access_enabled: false,
            members_enabled: crate::feature_flags::CUBE_MEMBERS_UI_ENABLED,
        }
    }
}

/// One entry of the left section menu. Each belongs to exactly one area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    DisplayAppearance,
    BackupProtection,
    PaymentChecks,
    AiAccess,
    DataExports,
    Members,
    BalancesConversion,
    LightningAddress,
    SparkConnections,
    WalletSigners,
    Node,
    Mobile,
    VaultConnections,
    VaultDataExports,
    Account,
    PlanBilling,
    Contacts,
    DevicesSecurity,
    Duress,
    RecoveryServices,
    Appearance,
    Launcher,
    BalancesMotion,
    Developer,
    Diagnostics,
    About,
}

impl Section {
    pub fn label(self) -> &'static str {
        match self {
            Section::DisplayAppearance => "Display & appearance",
            Section::BackupProtection => "Backup & protection",
            Section::PaymentChecks => "Payment checks",
            Section::AiAccess => "AI access",
            Section::DataExports | Section::VaultDataExports => "Data & exports",
            Section::Members => "Members",
            Section::BalancesConversion => "Balances & conversion",
            Section::LightningAddress => "Lightning address",
            Section::SparkConnections | Section::VaultConnections => "Connections",
            Section::WalletSigners => "Wallet & signers",
            Section::Node => "Node",
            Section::Mobile => "Mobile",
            Section::Account => "Account",
            Section::PlanBilling => "Plan & billing",
            Section::Contacts => "Contacts",
            Section::DevicesSecurity => "Devices & security",
            Section::Duress => "Duress mode",
            Section::RecoveryServices => "Recovery services",
            Section::Appearance => "Appearance",
            Section::Launcher => "Launcher",
            Section::BalancesMotion => "Balances & motion",
            Section::Developer => "Developer",
            Section::Diagnostics => "Diagnostics",
            Section::About => "About",
        }
    }

    pub const fn action_id(self) -> &'static str {
        match self {
            Section::DisplayAppearance => "tenshu.settings.section.DisplayAppearance",
            Section::BackupProtection => "tenshu.settings.section.BackupProtection",
            Section::PaymentChecks => "tenshu.settings.section.PaymentChecks",
            Section::AiAccess => "tenshu.settings.section.AiAccess",
            Section::DataExports => "tenshu.settings.section.DataExports",
            Section::Members => "tenshu.settings.section.Members",
            Section::BalancesConversion => "tenshu.settings.section.BalancesConversion",
            Section::LightningAddress => "tenshu.settings.section.LightningAddress",
            Section::SparkConnections => "tenshu.settings.section.SparkConnections",
            Section::WalletSigners => "tenshu.settings.section.WalletSigners",
            Section::Node => "tenshu.settings.section.Node",
            Section::Mobile => "tenshu.settings.section.Mobile",
            Section::VaultConnections => "tenshu.settings.section.VaultConnections",
            Section::VaultDataExports => "tenshu.settings.section.VaultDataExports",
            Section::Account => "tenshu.settings.section.Account",
            Section::PlanBilling => "tenshu.settings.section.PlanBilling",
            Section::Contacts => "tenshu.settings.section.Contacts",
            Section::DevicesSecurity => "tenshu.settings.section.DevicesSecurity",
            Section::Duress => "tenshu.settings.section.Duress",
            Section::RecoveryServices => "tenshu.settings.section.RecoveryServices",
            Section::Appearance => "tenshu.settings.section.Appearance",
            Section::Launcher => "tenshu.settings.section.Launcher",
            Section::BalancesMotion => "tenshu.settings.section.BalancesMotion",
            Section::Developer => "tenshu.settings.section.Developer",
            Section::Diagnostics => "tenshu.settings.section.Diagnostics",
            Section::About => "tenshu.settings.section.About",
        }
    }

    pub fn to_preferences_section(self) -> Option<PreferencesSection> {
        match self {
            Section::Appearance => Some(PreferencesSection::Appearance),
            Section::Launcher => Some(PreferencesSection::Launcher),
            Section::BalancesMotion => Some(PreferencesSection::Balances),
            Section::Developer => Some(PreferencesSection::Developer),
            Section::Diagnostics => Some(PreferencesSection::Diagnostics),
            Section::About => Some(PreferencesSection::About),
            _ => None,
        }
    }

    pub fn to_connect_section(self) -> Option<ConnectSheetSection> {
        match self {
            Section::Account => Some(ConnectSheetSection::Account),
            Section::PlanBilling => Some(ConnectSheetSection::PlanBilling),
            Section::Contacts => Some(ConnectSheetSection::Contacts),
            Section::DevicesSecurity => Some(ConnectSheetSection::DevicesSecurity),
            Section::Duress => Some(ConnectSheetSection::Duress),
            Section::RecoveryServices => Some(ConnectSheetSection::RecoveryServices),
            _ => None,
        }
    }

    pub fn from_connect_section(section: ConnectSheetSection) -> Self {
        match section {
            ConnectSheetSection::Account => Section::Account,
            ConnectSheetSection::PlanBilling => Section::PlanBilling,
            ConnectSheetSection::Contacts => Section::Contacts,
            ConnectSheetSection::DevicesSecurity => Section::DevicesSecurity,
            ConnectSheetSection::Duress => Section::Duress,
            ConnectSheetSection::RecoveryServices => Section::RecoveryServices,
        }
    }

    fn icon<'a>(self) -> Option<Text<'a>> {
        match self {
            Section::DisplayAppearance => Some(circle_half_icon()),
            Section::BackupProtection => Some(shield_check_icon()),
            Section::PaymentChecks => Some(check_circle_icon()),
            Section::AiAccess => Some(code_slash_icon()),
            Section::DataExports | Section::VaultDataExports => Some(file_earmark_icon()),
            Section::Members => Some(people_icon()),
            Section::BalancesConversion => Some(arrow_left_right_icon()),
            Section::LightningAddress => Some(lightning_outline_icon()),
            Section::SparkConnections | Section::VaultConnections => Some(plug_icon()),
            Section::WalletSigners => Some(wallet_icon()),
            Section::Node => Some(network_icon()),
            Section::Mobile => Some(phone_icon()),
            Section::Account => Some(person_outline_icon()),
            Section::PlanBilling => Some(credit_card_icon()),
            Section::Contacts => Some(people_icon()),
            Section::DevicesSecurity => Some(laptop_icon()),
            Section::Duress | Section::RecoveryServices => Some(shield_check_icon()),
            Section::Appearance => Some(circle_half_icon()),
            Section::Launcher => Some(cube_outline_icon()),
            Section::BalancesMotion => Some(eye_outline_icon()),
            Section::Developer => Some(code_slash_icon()),
            Section::Diagnostics => Some(activity_icon()),
            Section::About => Some(tooltip_icon()),
        }
    }
}

/// Where the sheet was opened: the launcher, or a Cube named by its stable
/// id (not its name, which can change and never shows in the toggle).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Place {
    Launcher,
    Cube(String),
}

impl Place {
    /// Whether the toggle in this place offers `area` given the Cube's capabilities.
    pub fn offers_with(&self, area: Area, capabilities: CubeCapabilities) -> bool {
        toggle_items_for(self, capabilities).contains(&ToggleItem::Area(area))
    }

    /// The area shown the first time Settings opens here.
    pub fn first_area(&self) -> Area {
        match self {
            Place::Launcher => Area::ThisDevice,
            Place::Cube(_) => Area::Cube,
        }
    }
}

/// One entry of the area toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleItem {
    Area(Area),
    Divider,
}

/// The toggle, left to right. Inside a Cube: Cube, Spark (when available on the
/// Cube's chain), Vault, a divider, Connect, This device. In the launcher:
/// Connect, This device.
#[cfg(test)]
pub fn toggle_items(place: &Place) -> Vec<ToggleItem> {
    toggle_items_for(place, CubeCapabilities::default())
}

pub fn toggle_items_for(place: &Place, capabilities: CubeCapabilities) -> Vec<ToggleItem> {
    match place {
        Place::Launcher => vec![
            ToggleItem::Area(Area::Connect),
            ToggleItem::Area(Area::ThisDevice),
        ],
        Place::Cube(_) => {
            let mut items = vec![ToggleItem::Area(Area::Cube)];
            if capabilities.spark_available {
                items.push(ToggleItem::Area(Area::Spark));
            }
            items.push(ToggleItem::Area(Area::Vault));
            items.push(ToggleItem::Divider);
            items.push(ToggleItem::Area(Area::Connect));
            items.push(ToggleItem::Area(Area::ThisDevice));
            items
        }
    }
}

/// The last area shown, kept apart for the launcher and for each Cube.
#[derive(Debug, Default)]
pub struct AreaMemory {
    launcher: Option<Area>,
    cubes: HashMap<String, Area>,
}

impl AreaMemory {
    /// The area to open on: the last one shown here, else the first area.
    #[cfg(test)]
    pub fn last_area(&self, place: &Place) -> Area {
        self.last_area_for(place, CubeCapabilities::default())
    }

    pub fn last_area_for(&self, place: &Place, capabilities: CubeCapabilities) -> Area {
        let stored = match place {
            Place::Launcher => self.launcher,
            Place::Cube(id) => self.cubes.get(id).copied(),
        };
        stored
            .filter(|area| place.offers_with(*area, capabilities))
            .unwrap_or_else(|| place.first_area())
    }

    #[cfg(test)]
    pub fn remember(&mut self, place: &Place, area: Area) {
        self.remember_with(place, area, CubeCapabilities::default());
    }

    pub fn remember_with(&mut self, place: &Place, area: Area, capabilities: CubeCapabilities) {
        if !place.offers_with(area, capabilities) {
            return;
        }
        match place {
            Place::Launcher => self.launcher = Some(area),
            Place::Cube(id) => {
                self.cubes.insert(id.clone(), area);
            }
        }
    }
}

/// State owned by the This device area while the Settings sheet is open.
#[derive(Default)]
pub struct ThisDeviceState {
    pub page: PreferencesPageState,
    pub worldview_changed: Option<coincube_ui::theme::WorldviewMode>,
    pub about: super::about::AboutState,
    pub diagnostics: super::diagnostics::DiagnosticsState,
}

/// State owned by the Connect area while the Settings sheet is open.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConnectAreaState {
    /// Whether the inline sign-in / create-account flow is open inside Account.
    pub auth_open: bool,
}

/// View inputs for the Connect area, borrowed from the originating tab.
#[derive(Default)]
pub struct ConnectModel<'a> {
    pub account: Option<&'a ConnectAccountPanel>,
    pub live_updates: Option<ConnectionStatus>,
}

/// An open sheet.
pub struct SettingsSheet {
    pub origin: OverlayOrigin,
    pub place: Place,
    pub area: Area,
    pub section: Section,
    pub capabilities: CubeCapabilities,
    pub this_device: ThisDeviceState,
    pub connect: ConnectAreaState,
}

impl SettingsSheet {
    /// Opens on the last area shown in `place` and records it as shown.
    #[cfg(test)]
    pub fn open(origin: OverlayOrigin, place: Place, memory: &mut AreaMemory) -> Self {
        Self::open_at(
            origin,
            place,
            memory,
            None,
            super::diagnostics::DiagnosticsState::default(),
        )
    }

    /// Opens at `area_override` if offered in `place`, else the last area shown
    /// there, initialized with this device's diagnostics snapshot.
    #[cfg(test)]
    pub fn open_at(
        origin: OverlayOrigin,
        place: Place,
        memory: &mut AreaMemory,
        area_override: Option<Area>,
        diagnostics: super::diagnostics::DiagnosticsState,
    ) -> Self {
        Self::open_at_with_capabilities(
            origin,
            place,
            memory,
            area_override,
            CubeCapabilities::default(),
            diagnostics,
        )
    }

    /// Opens at `area_override` if offered in `place` under `capabilities`,
    /// else the last area shown there.
    pub fn open_at_with_capabilities(
        origin: OverlayOrigin,
        place: Place,
        memory: &mut AreaMemory,
        area_override: Option<Area>,
        capabilities: CubeCapabilities,
        diagnostics: super::diagnostics::DiagnosticsState,
    ) -> Self {
        let area = area_override
            .filter(|area| place.offers_with(*area, capabilities))
            .unwrap_or_else(|| memory.last_area_for(&place, capabilities));
        memory.remember_with(&place, area, capabilities);
        let section = area.first_section();
        let mut this_device = ThisDeviceState {
            diagnostics,
            ..Default::default()
        };
        if let Some(pref_section) = section.to_preferences_section() {
            this_device.page.select(pref_section);
        }
        Self {
            origin,
            place,
            area,
            section,
            capabilities,
            this_device,
            connect: ConnectAreaState::default(),
        }
    }

    /// The visible left-menu sections for the sheet's active area.
    pub fn visible_sections(&self, show_duress: bool) -> Vec<Section> {
        self.area
            .sections_for_capabilities(show_duress, self.capabilities)
    }

    /// Shows `area` if the toggle offers it here, on its first section.
    pub fn select_area(&mut self, area: Area, memory: &mut AreaMemory) {
        if !self.place.offers_with(area, self.capabilities) {
            return;
        }
        if self.area != area {
            self.area = area;
            self.section = area.first_section();
            self.connect.auth_open = false;
            if let Some(pref_section) = self.section.to_preferences_section() {
                self.this_device.page.select(pref_section);
            }
        }
        memory.remember_with(&self.place, area, self.capabilities);
    }

    /// Shows `section` if it is currently visible in the active area.
    pub fn select_section(&mut self, section: Section) {
        if self.visible_sections(false).contains(&section) {
            if self.section != section {
                self.section = section;
                self.connect.auth_open = false;
            }
            if let Some(pref_section) = section.to_preferences_section() {
                self.this_device.page.select(pref_section);
            }
        }
    }

    /// Shows a Connect section, keeping Duress behind its account gate.
    pub fn select_connect_section(&mut self, section: ConnectSheetSection, allow_duress: bool) {
        if self.area != Area::Connect {
            return;
        }
        let target = if section == ConnectSheetSection::Duress && !allow_duress {
            ConnectSheetSection::Account
        } else {
            section
        };
        let next = Section::from_connect_section(target);
        if self.section != next {
            self.section = next;
            self.connect.auth_open = false;
        }
    }
}

/// An active full-screen / own-screen flow launched from inside Settings.
/// While one of these is running, Settings closes so the flow owns the screen,
/// and [`SettingsReturnTarget`] remembers where to return when it finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnScreenFlow {
    RecoveryKit,
    RecoveryPhrase,
    VaultDescriptor,
    DescriptorCopyReview,
    WalletDescriptorExport,
    RegisterWallet,
    VaultImportExport,
    ConnectPlanChooser,
}

/// The Settings destination to reopen when an [`OwnScreenFlow`] completes or
/// is cancelled on the same origin tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsReturnTarget {
    pub origin: OverlayOrigin,
    pub area: Area,
    pub section: Section,
    pub flow: OwnScreenFlow,
}

/// The GUI's Settings state: the open sheet, if any, the return target for an
/// active own-screen flow launched from Settings, and the remembered areas,
/// which outlive the sheet.
#[derive(Default)]
pub struct SettingsState {
    pub sheet: Option<SettingsSheet>,
    pub return_target: Option<SettingsReturnTarget>,
    pub memory: AreaMemory,
}

#[derive(Debug, Clone)]
pub enum Message {
    FocusAction(Id),
    SelectArea(Area),
    SelectSection(Section),
    App(crate::app::view::Message),
    Connect(ConnectSheetMessage),
    ThisDevice(preferences_view::Message),
    Close,
}

pub fn view<'a>(
    sheet: &'a SettingsSheet,
    this_device_model: preferences_view::ViewModel<'a>,
    connect_model: ConnectModel<'a>,
    cube_content: Option<Element<'a, crate::app::view::Message>>,
) -> Element<'a, Message> {
    let title = Column::new()
        .push(
            iced::widget::text(localized_copy("Settings"))
                .size(frame::TITLE_SIZE)
                .line_height(iced::widget::text::LineHeight::Relative(
                    frame::TITLE_LINE_HEIGHT,
                ))
                .font(font::SEMIBOLD)
                .style(theme::design::text::ink),
        )
        .push(
            design_text::body(localized_copy(sheet.area.description()))
                .size(frame::LINE_SIZE)
                .style(theme::design::text::muted),
        )
        .spacing(frame::LINE_GAP)
        .width(Length::Fill);

    let close = FocusableAction::new(
        CLOSE_ID,
        container(
            Row::new()
                .push(
                    cross_icon()
                        .size(frame::CLOSE_ICON_SIZE)
                        .style(theme::design::text::ink),
                )
                .push(design_text::label(localized_copy("Close")).size(frame::CLOSE_TEXT_SIZE))
                .spacing(6)
                .align_y(Alignment::Center),
        )
        .center_y(Length::Fill),
        Message::FocusAction,
    )
    .height(Length::Fixed(frame::CLOSE_HEIGHT))
    .padding(iced::Padding {
        left: 10.0,
        right: 12.0,
        ..iced::Padding::ZERO
    })
    .style(|theme, status| {
        theme::design::button::action(
            theme,
            status,
            ActionKind::Secondary,
            theme::design::button::ActionShape::Compact,
        )
    })
    .on_press(Message::Close);

    let header = container(
        Row::new()
            .push(title)
            .push(toggle(&sheet.place, sheet.area, sheet.capabilities))
            .push(close)
            .spacing(16)
            .align_y(Alignment::Center),
    )
    .padding(iced::Padding {
        top: 0.0,
        right: frame::HEADER_PADDING_RIGHT,
        bottom: 0.0,
        left: frame::HEADER_PADDING_LEFT,
    })
    // The design's 88px header includes its bottom rule.
    .center_y(Length::Fixed(frame::HEADER_HEIGHT - frame::RULE_WIDTH))
    .width(Length::Fill);

    let show_duress = sheet.area == Area::Connect
        && connect_model.account.is_some_and(|acct| {
            !acct.requires_authenticated_reopen()
                && matches!(acct.step, ConnectFlowStep::Dashboard)
                && acct.show_duress()
        });
    let visible_sections = sheet.visible_sections(show_duress);
    let active_section = if visible_sections.contains(&sheet.section) {
        sheet.section
    } else {
        visible_sections
            .first()
            .copied()
            .unwrap_or_else(|| sheet.area.first_section())
    };

    let sections = visible_sections.into_iter().map(|section| {
        let item = segment(
            section.action_id(),
            section,
            localized_copy(section.label()),
        );
        match section.icon() {
            Some(icon) => item.icon(icon),
            None => item,
        }
    });
    let menu = container(
        nav_list(sections, Some(active_section), Message::FocusAction)
            .on_select(Message::SelectSection),
    )
    .padding(frame::MENU_PADDING)
    // Likewise, the 232px menu includes its right rule.
    .width(Length::Fixed(frame::MENU_WIDTH - frame::RULE_WIDTH))
    .height(Length::Fill);

    let area_content: Element<'a, Message> = match sheet.area {
        Area::Connect => match connect_model.account {
            Some(acct) => connect_area_content(
                acct,
                active_section
                    .to_connect_section()
                    .unwrap_or(ConnectSheetSection::Account),
                sheet.connect.auth_open,
                connect_model.live_updates,
            )
            .map(Message::Connect),
            None => section_title(active_section),
        },
        Area::ThisDevice => preferences_view::section_content_with_title(
            localized_copy(active_section.label()),
            &sheet.this_device.page,
            this_device_model,
        )
        .map(Message::ThisDevice),
        Area::Vault if !sheet.capabilities.has_vault => Column::new()
            .push(section_title(active_section))
            .push(vault_empty_state())
            .width(Length::Fill)
            .into(),
        Area::Cube | Area::Spark | Area::Vault => Column::new()
            .push(section_title(active_section))
            .push_maybe(cube_content.map(|el| el.map(Message::App)))
            .width(Length::Fill)
            .into(),
    };

    let content = iced::widget::scrollable(
        container(container(area_content).max_width(frame::CONTENT_MAX_WIDTH))
            .padding(iced::Padding {
                top: frame::CONTENT_PADDING_TOP,
                right: frame::CONTENT_PADDING_SIDES,
                bottom: frame::CONTENT_PADDING_BOTTOM,
                left: frame::CONTENT_PADDING_SIDES,
            })
            .width(Length::Fill),
    )
    .id(CONTENT_SCROLL_ID)
    .width(Length::Fill)
    .height(Length::Fill);

    let body = Row::new()
        .push(menu)
        .push(vertical_rule())
        .push(content)
        .height(Length::Fill);

    container(
        Column::new()
            .push(header)
            .push(horizontal_rule())
            .push(body)
            .height(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .clip(true)
    .style(sheet_style)
    .into()
}

fn section_title<'a>(section: Section) -> Element<'a, Message> {
    container(
        iced::widget::text(localized_copy(section.label()))
            .size(frame::SECTION_TITLE_SIZE)
            .line_height(iced::widget::text::LineHeight::Relative(
                frame::SECTION_TITLE_LINE_HEIGHT,
            ))
            .font(font::SEMIBOLD)
            .style(theme::design::text::ink),
    )
    .padding(iced::Padding::default().bottom(16))
    .into()
}

fn vault_empty_state<'a>() -> Element<'a, Message> {
    Column::new()
        .push(
            design_text::body(localized_copy("No Vault in this Cube yet."))
                .style(theme::design::text::muted),
        )
        .push(
            ActionButton::new(
                VAULT_SETUP_ID,
                localized_copy("Set up Vault"),
                ActionKind::Primary,
                Message::FocusAction,
            )
            .on_press(Message::App(crate::app::view::Message::SetupVault)),
        )
        .spacing(16)
        .width(Length::Fill)
        .into()
}

/// The area toggle: a 2px inset group of 30px items; the current item takes
/// the selected fill and semibold text.
fn toggle<'a>(
    place: &Place,
    current: Area,
    capabilities: CubeCapabilities,
) -> Element<'a, Message> {
    let row = toggle_items_for(place, capabilities).into_iter().fold(
        Row::new()
            .spacing(frame::TOGGLE_INSET)
            .align_y(Alignment::Center),
        |row, item| match item {
            ToggleItem::Divider => row.push(
                container(
                    container(iced::widget::Space::new())
                        .width(Length::Fixed(1.0))
                        .height(Length::Fixed(18.0))
                        .style(theme::design::control::divider),
                )
                .padding([0, 4]),
            ),
            ToggleItem::Area(area) => row.push(toggle_item(area, area == current)),
        },
    );
    container(row)
        .padding(frame::TOGGLE_INSET)
        .style(|theme| theme::design::control::segmented_frame(theme, theme::design::radius::MENU))
        .into()
}

fn toggle_item<'a>(area: Area, selected: bool) -> Element<'a, Message> {
    let label = |weight| {
        iced::widget::text(localized_copy(area.label()))
            .size(frame::TOGGLE_TEXT_SIZE)
            .font(weight)
    };
    // Reserve the selected label's width even when it is not selected.
    // Otherwise the font-weight change moves the whole toggle and title column.
    let label = iced::widget::stack![
        label(font::SEMIBOLD).color(iced::Color::TRANSPARENT),
        label(if selected {
            font::SEMIBOLD
        } else {
            font::MEDIUM
        }),
    ];
    let content = container(
        Row::new()
            .push(area.icon().size(16))
            .push(label)
            .spacing(6)
            .align_y(Alignment::Center),
    )
    .center_y(Length::Fill);
    FocusableAction::new(area.action_id(), content, Message::FocusAction)
        .style(move |theme, status| {
            let mut style = theme::design::control::segment(
                theme,
                status,
                selected,
                theme::design::radius::CONTROL,
            );
            style.border.width = 0.0;
            style
        })
        .height(Length::Fixed(frame::TOGGLE_ITEM_HEIGHT))
        .padding([0.0, 12.0])
        .focus_radius(theme::design::radius::CONTROL)
        .on_press(Message::SelectArea(area))
        .into()
}

fn horizontal_rule<'a>() -> Element<'a, Message> {
    container(iced::widget::Space::new())
        .width(Length::Fill)
        .height(Length::Fixed(frame::RULE_WIDTH))
        .style(theme::design::control::divider)
        .into()
}

fn vertical_rule<'a>() -> Element<'a, Message> {
    container(iced::widget::Space::new())
        .width(Length::Fixed(frame::RULE_WIDTH))
        .height(Length::Fill)
        .style(theme::design::control::divider)
        .into()
}

/// The sheet surface, as App preferences draws it: panel fill, 12px radius,
/// a drop shadow and no outline.
fn sheet_style(theme: &theme::Theme) -> container::Style {
    let shell = &theme.colors.shell;
    container::Style {
        text_color: Some(shell.ink),
        background: Some(iced::Background::Color(shell.panel)),
        border: iced::Border {
            radius: 12.0.into(),
            ..Default::default()
        },
        shadow: iced::Shadow {
            color: shell.shadow,
            offset: iced::Vector::new(0.0, 24.0),
            blur_radius: 48.0,
        },
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(place: &Place) -> Vec<&'static str> {
        toggle_items(place)
            .into_iter()
            .map(|item| match item {
                ToggleItem::Area(area) => area.label(),
                ToggleItem::Divider => "|",
            })
            .collect()
    }

    fn cube(id: &str) -> Place {
        Place::Cube(id.to_string())
    }

    #[test]
    fn toggle_in_cube_reads_cube_spark_vault_divider_connect_this_device() {
        assert_eq!(
            labels(&cube("cube-1")),
            ["Cube", "Spark", "Vault", "|", "Connect", "This device"]
        );
    }

    #[test]
    fn toggle_in_launcher_reads_connect_and_this_device() {
        assert_eq!(labels(&Place::Launcher), ["Connect", "This device"]);
    }

    #[test]
    fn toggle_never_shows_a_cube_name() {
        let named = cube("Satoshi's Savings");
        assert_eq!(toggle_items(&named), toggle_items(&cube("other")));
        for label in labels(&named) {
            assert!(!label.contains("Satoshi"), "{}", label);
            assert!(!label.contains('·'), "{}", label);
        }
        // Spanish copy must not bring a name in either.
        coincube_ui::locale::render_in(coincube_ui::locale::Language::Spanish, || {
            for item in toggle_items(&named) {
                if let ToggleItem::Area(area) = item {
                    assert!(!localized_copy(area.label()).contains("Satoshi"));
                }
            }
        });
    }

    #[test]
    fn last_area_is_remembered_per_launcher_and_per_cube() {
        let mut memory = AreaMemory::default();
        let (a, b) = (cube("a"), cube("b"));
        memory.remember(&Place::Launcher, Area::Connect);
        memory.remember(&a, Area::Vault);
        assert_eq!(memory.last_area(&Place::Launcher), Area::Connect);
        assert_eq!(memory.last_area(&a), Area::Vault);
        assert_eq!(memory.last_area(&b), Area::Cube, "untouched Cube");

        // Switching areas in an open sheet is what gets remembered.
        let origin = test_origin();
        let mut sheet = SettingsSheet::open(origin.clone(), b.clone(), &mut memory);
        assert_eq!(sheet.area, Area::Cube);
        sheet.select_area(Area::ThisDevice, &mut memory);
        assert_eq!(sheet.section, Section::Appearance);
        assert_eq!(memory.last_area(&b), Area::ThisDevice);
        assert_eq!(memory.last_area(&a), Area::Vault);
        assert_eq!(memory.last_area(&Place::Launcher), Area::Connect);

        // The launcher toggle has no Cube area, so it can never be stored there.
        memory.remember(&Place::Launcher, Area::Spark);
        assert_eq!(memory.last_area(&Place::Launcher), Area::Connect);
        let mut launcher = SettingsSheet::open(origin, Place::Launcher, &mut memory);
        assert_eq!(launcher.area, Area::Connect);
        launcher.select_area(Area::Vault, &mut memory);
        assert_eq!(launcher.area, Area::Connect);

        // Sections outside the area are refused.
        launcher.select_section(Section::Node);
        assert_eq!(launcher.section, Section::Account);
        launcher.select_section(Section::Contacts);
        assert_eq!(launcher.section, Section::Contacts);
    }

    #[test]
    fn first_open_is_cube_in_a_cube_and_this_device_in_the_launcher() {
        let mut memory = AreaMemory::default();
        let in_cube = SettingsSheet::open(test_origin(), cube("a"), &mut memory);
        assert_eq!(in_cube.area, Area::Cube);
        assert_eq!(in_cube.section, Section::DisplayAppearance);
        let launcher = SettingsSheet::open(test_origin(), Place::Launcher, &mut memory);
        assert_eq!(launcher.area, Area::ThisDevice);
        assert_eq!(launcher.section, Section::Appearance);
    }

    /// Measure the real widgets, including the rules, rather than asserting
    /// that layout constants have the expected values.
    #[test]
    fn areas_share_the_design_frame_without_moving_header_controls() {
        use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
        for bytes in [
            font::REGULAR_BYTES,
            font::MEDIUM_BYTES,
            font::SEMIBOLD_BYTES,
        ] {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(std::borrow::Cow::Borrowed(bytes));
        }
        let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        ))
        .expect("software renderer");
        let mut memory = AreaMemory::default();
        let mut mismatches = Vec::new();
        for place in [Place::Launcher, cube("stable-id")] {
            let mut sheet = SettingsSheet::open(test_origin(), place.clone(), &mut memory);
            let mut first_header = None;
            for item in toggle_items(&place) {
                let ToggleItem::Area(area) = item else {
                    continue;
                };
                sheet.select_area(area, &mut memory);
                let mut element = view(&sheet, Default::default(), Default::default(), None);
                let mut tree = Tree::new(element.as_widget());
                let node = element.as_widget_mut().layout(
                    &mut tree,
                    &renderer,
                    &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1040.0, 744.0)),
                );
                let frame = Layout::new(&node).children().next().unwrap();
                let mut rows = frame.children();
                let header = rows.next().unwrap();
                let rule = rows.next().unwrap();
                let body = rows.next().unwrap();
                let header_height = header.bounds().height + rule.bounds().height;
                if header_height != 88.0 || body.bounds().y != 88.0 {
                    mismatches.push(format!(
                        "{area:?}: header is {header_height}px, expected 88"
                    ));
                }
                let mut columns = body.children();
                let menu = columns.next().unwrap();
                let rule = columns.next().unwrap();
                let content = columns.next().unwrap();
                let menu_width = menu.bounds().width + rule.bounds().width;
                if menu_width != 232.0 || content.bounds().x != 232.0 {
                    mismatches.push(format!("{area:?}: menu is {menu_width}px, expected 232"));
                }

                let header_row = header.children().next().unwrap();
                let mut controls = header_row.children();
                let title = controls.next().unwrap().children().next().unwrap().bounds();
                let toggle = controls.next().unwrap().bounds();
                let close = controls.next().unwrap().bounds();
                let positions = [title.position(), toggle.position(), close.position()];
                if let Some(first) = first_header {
                    if positions != first {
                        mismatches.push(format!(
                            "{area:?}: header moved from {first:?} to {positions:?}"
                        ));
                    }
                } else {
                    first_header = Some(positions);
                }
            }
        }
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }

    #[test]
    fn escape_closes_the_sheet() {
        use super::super::{CoincubeDirectory, GlobalSettings, Key, Message as GuiMessage};
        with_runtime(|path| {
            let root = CoincubeDirectory::new(path.to_path_buf());
            GlobalSettings::load_or_initialize_preferences(&root).unwrap();
            let mut gui = this_device_tests::launcher_gui(&root);

            let _ = gui.open_settings_sheet(None);
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("the test hook opens Settings");
            assert_eq!(sheet.place, Place::Launcher);
            assert_eq!(sheet.area, Area::ThisDevice);
            // The sheet is what the window draws.
            drop(gui.view());

            let _ = gui.update(GuiMessage::KeyPressed(Key::Escape));
            assert!(gui.settings.sheet.is_none(), "Esc closes Settings");

            // Close does the same, and the area shown last is kept.
            let _ = gui.open_settings_sheet(None);
            let _ = gui.update(GuiMessage::SettingsSheet(Message::SelectArea(
                Area::Connect,
            )));
            let _ = gui.update(GuiMessage::SettingsSheet(Message::Close));
            assert!(gui.settings.sheet.is_none(), "Close closes Settings");
            let _ = gui.open_settings_sheet(None);
            assert_eq!(gui.settings.sheet.as_ref().unwrap().area, Area::Connect);
        });
    }

    #[test]
    fn gui_remembers_areas_by_cube_identity_when_tabs_change() {
        use super::super::{home, tab, Message as GuiMessage, GUI};
        with_runtime(|path| {
            let (first, _) = crate::app::shell_tests::bitcoin_app(path);
            let (second, _) = crate::app::shell_tests::bitcoin_app(path);
            let first_id = first.cube_settings().id.clone();
            let second_id = second.cube_settings().id.clone();
            assert_ne!(first_id, second_id);
            let mut gui = GUI::reviewer_claim_gui(first, second);
            let (home, startup) =
                home::Home::new_for_chain(gui.config.coincube_directory.clone(), None);
            drop(startup);
            let pane_id = gui.focus.unwrap();
            gui.panes
                .get_mut(pane_id)
                .unwrap()
                .tabs
                .push(tab::Tab::new(3, tab::State::Home(home)));

            for (index, place, area) in [
                (0, Place::Cube(first_id), Area::Spark),
                (1, Place::Cube(second_id), Area::Vault),
                (2, Place::Launcher, Area::Connect),
            ] {
                gui.panes.get_mut(pane_id).unwrap().focused_tab = index;
                drop(gui.open_settings_sheet(None));
                assert_eq!(gui.settings.sheet.as_ref().unwrap().place, place);
                drop(gui.update(GuiMessage::SettingsSheet(Message::SelectArea(area))));
                drop(gui.close_settings_sheet());
            }
            for (index, expected) in [(2, Area::Connect), (0, Area::Spark), (1, Area::Vault)] {
                gui.panes.get_mut(pane_id).unwrap().focused_tab = index;
                drop(gui.open_settings_sheet(None));
                assert_eq!(gui.settings.sheet.as_ref().unwrap().area, expected);
                drop(gui.close_settings_sheet());
            }
        });
    }

    #[test]
    fn stale_origins_and_emergency_seals_clear_settings() {
        use super::super::{tab, CoincubeDirectory, Message as GuiMessage};
        with_runtime(|path| {
            let root = CoincubeDirectory::new(path.to_path_buf());
            let mut gui = this_device_tests::launcher_gui(&root);
            let pane_id = gui.focus.unwrap();
            drop(gui.open_settings_sheet(None));
            let old_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            gui.panes.get_mut(pane_id).unwrap().tabs[0].id += 1;
            drop(gui.update(GuiMessage::SettingsSheet(Message::SelectArea(
                Area::Connect,
            ))));
            assert!(gui.settings.sheet.is_none());
            assert_eq!(
                gui.settings.memory.last_area(&Place::Launcher),
                Area::ThisDevice
            );

            drop(gui.open_settings_sheet(None));
            assert!(gui.settings.sheet.is_some());
            gui.seal_decoy_session_surface(pane_id, old_id + 1);
            assert!(gui.settings.sheet.is_none());

            drop(gui.open_settings_sheet(None));
            assert!(gui.settings.sheet.is_some());
            gui.panes.get_mut(pane_id).unwrap().tabs[0].state = tab::State::DuressActive(
                crate::app::view::duress::active_screen::DuressActiveScreen::new(),
            );
            gui.seal_verified_seed_export_duress_surface(pane_id, old_id + 1);
            assert!(gui.settings.sheet.is_none());
        });
    }

    #[test]
    fn rendered_sheet_keeps_keyboard_focus_out_of_the_background() {
        use iced::advanced::widget::operation::{self, Focusable, Operation, Outcome};
        use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
        use iced::futures::StreamExt;
        with_runtime(|path| {
            let root = super::super::CoincubeDirectory::new(path.to_path_buf());
            let mut gui = this_device_tests::launcher_gui(&root);
            let open = gui.open_settings_sheet(None);
            let next = gui.move_keyboard_focus(false);
            let previous = gui.move_keyboard_focus(true);
            let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
                font::REGULAR,
                iced::Pixels(14.0),
                Some("tiny-skia"),
            ))
            .expect("software renderer");
            let mut element = gui.view();
            let mut tree = Tree::new(element.as_widget());
            let node = element.as_widget_mut().layout(
                &mut tree,
                &renderer,
                &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1440.0, 900.0)),
            );
            #[derive(Default)]
            struct FocusIds(Vec<Id>);
            impl Operation for FocusIds {
                fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                    operate(self);
                }
                fn focusable(
                    &mut self,
                    id: Option<&Id>,
                    _: iced::Rectangle,
                    _: &mut dyn Focusable,
                ) {
                    if let Some(id) = id {
                        self.0.push(id.clone());
                    }
                }
            }
            let mut ids = FocusIds::default();
            element
                .as_widget_mut()
                .operate(&mut tree, Layout::new(&node), &renderer, &mut ids);
            let expected = [
                Area::Connect.action_id(),
                Area::ThisDevice.action_id(),
                CLOSE_ID,
            ]
            .iter()
            .map(|id| Id::new(id))
            .chain(
                Area::ThisDevice
                    .sections()
                    .iter()
                    .map(|section| Id::from(section.action_id())),
            )
            .collect::<Vec<_>>();
            assert!(
                ids.0.starts_with(&expected),
                "Settings header and section menu lead the Tab order: {:?}",
                ids.0
            );
            assert!(
                !ids.0.iter().any(|id| {
                    let debug = format!("{id:?}");
                    debug.contains("launcher") || debug.contains("shell")
                }),
                "only Settings controls enter the Tab order: {:?}",
                ids.0
            );
            for (task, expected_focus) in [
                (open, Id::new(CLOSE_ID)),
                (next, Id::from(Section::Appearance.action_id())),
                (previous, Id::new(CLOSE_ID)),
            ] {
                iced::futures::executor::block_on(async {
                    let mut stream = iced_runtime::task::into_stream(task).expect("focus task");
                    while let Some(action) = stream.next().await {
                        if let iced_runtime::Action::Widget(mut operation) = action {
                            loop {
                                element.as_widget_mut().operate(
                                    &mut tree,
                                    Layout::new(&node),
                                    &renderer,
                                    &mut operation::black_box(operation.as_mut()),
                                );
                                match operation.finish() {
                                    Outcome::Chain(next) => operation = next,
                                    _ => break,
                                }
                            }
                        }
                    }
                });
                let mut focused = operation::focusable::find_focused();
                element.as_widget_mut().operate(
                    &mut tree,
                    Layout::new(&node),
                    &renderer,
                    &mut operation::black_box(&mut focused),
                );
                assert!(matches!(focused.finish(), Outcome::Some(id) if id == expected_focus));
            }
        });
    }

    fn with_runtime(test: impl FnOnce(&std::path::Path) + Send + 'static) {
        // GUI update uses the same extra stack headroom as sibling GUI tests.
        let result = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let _guard = crate::app::session::test_guard();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let directory = tempfile::tempdir().unwrap();
                test(directory.path());
            })
            .unwrap()
            .join();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    fn test_origin() -> OverlayOrigin {
        let (_, pane) = iced::widget::pane_grid::State::new(());
        OverlayOrigin {
            pane,
            tab_id: 1,
            source: crate::gui::tab::PreferencesSource::Home,
            focus: None,
        }
    }
}

#[cfg(test)]
pub(super) mod this_device_tests {
    use super::super::*;
    use super::{Area, Section};
    use crate::app::state::preferences::PreferencesPageState;

    #[test]
    fn this_device_menu_lists_six_sections_and_no_stream_status() {
        let labels: Vec<&str> = Area::ThisDevice
            .sections()
            .iter()
            .map(|section| section.label())
            .collect();
        assert_eq!(
            labels,
            [
                "Appearance",
                "Launcher",
                "Balances & motion",
                "Developer",
                "Diagnostics",
                "About",
            ]
        );

        let _guard = crate::app::session::test_guard();
        let result = std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let dir = tempfile::tempdir().unwrap();
                let root = CoincubeDirectory::new(dir.path().to_path_buf());
                GlobalSettings::load_or_initialize_preferences(&root).unwrap();
                let mut gui = launcher_gui(&root);
                let _ = gui.open_settings_sheet_at(None, Some(Area::ThisDevice));
                let _ = gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Diagnostics,
                )));
                let sheet = gui.settings.sheet.as_ref().expect("Settings open");
                assert_eq!(sheet.area, Area::ThisDevice);
                assert_eq!(sheet.section, Section::Diagnostics);

                let inspection = crate::app::view::shared::landing::capture::inspect_full_window(
                    "this-device-diagnostics",
                    super::view(
                        sheet,
                        gui.preferences_view_model(),
                        Default::default(),
                        None,
                    ),
                    (1040, 768),
                    "dark",
                    coincube_ui::theme::Theme::dark(),
                );
                assert!(inspection
                    .contains("These settings apply to this device, not to any Cube or account."));
                for expected in [
                    "Appearance",
                    "Launcher",
                    "Balances & motion",
                    "Developer",
                    "Diagnostics",
                    "About",
                    "Logs",
                    "Repair device registration",
                ] {
                    assert!(
                        inspection.contains(expected),
                        "missing {:?} in {:?}",
                        expected,
                        inspection.text
                    );
                }
                assert!(
                    !inspection.contains("Stream status"),
                    "Diagnostics must not show Stream status: {:?}",
                    inspection.text
                );

                // Repair device registration keeps its inline confirm.
                let _ = gui.update(Message::SettingsSheet(super::Message::ThisDevice(
                    preferences_view::Message::ToggleRegistrationRepair,
                )));
                let sheet = gui.settings.sheet.as_ref().expect("Settings still open");
                let confirm = crate::app::view::shared::landing::capture::inspect_full_window(
                    "this-device-diagnostics-repair-confirm",
                    super::view(
                        sheet,
                        gui.preferences_view_model(),
                        Default::default(),
                        None,
                    ),
                    (1040, 768),
                    "dark",
                    coincube_ui::theme::Theme::dark(),
                );
                assert!(confirm.contains("Re-register this device with Connect?"));
                assert!(confirm.contains("Sign in and repair"));
                assert!(confirm.contains("Cancel"));
            })
            .unwrap()
            .join();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }
    use crate::app::settings::preferences::{LauncherStyle, PreferenceChange};

    /// S1: over a Cube on a test network, the Preferences and Connect sheets
    /// keep the top bar, and its test-network tag, above the sheet; over a
    /// mainnet Cube they still cover it (P-AppPrefs-InCube).
    #[test]
    fn sheets_keep_the_top_bar_only_over_a_test_network_cube() {
        let _guard = crate::app::session::test_guard();
        let root = tempfile::tempdir().unwrap();
        let (testnet, _) = crate::app::shell_tests::bitcoin_app_with_settings(
            root.path(),
            crate::app::settings::CubeSettings::new("Test".into(), crate::chain::ChainId::Testnet4),
        );
        let (mainnet, _) = crate::app::shell_tests::bitcoin_app(root.path());
        let gui = GUI::reviewer_claim_gui(testnet, mainnet);
        let pane = gui.focus.unwrap();
        let origin = |tab_id| OverlayOrigin {
            pane,
            tab_id,
            source: tab::PreferencesSource::App(0),
            focus: None,
        };
        assert!(gui.origin_on_test_network(&origin(1)));
        assert!(!gui.origin_on_test_network(&origin(2)));
    }

    #[test]
    fn settings_restore_intent_stays_in_cube_without_opening_account_sheet() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        // The full GUI update path overflows libtest's 2 MiB thread on Windows
        // debug builds; give it the headroom the sibling GUI tests use.
        let result = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir()
                    .join(format!("settings-restore-route-{}", uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&path).unwrap();
                let root = CoincubeDirectory::new(path.clone());
                let (app, _) = crate::app::shell_tests::bitcoin_app(&path);
                let pane = pane::Pane::new_with_tab(tab::State::App(app));
                let (panes, pane_id) = pane_grid::State::new(pane);
                let mut gui = GUI {
                    panes,
                    focus: Some(pane_id),
                    config: Config::new(root, None),
                    window_id: None,
                    window_init: None,
                    window_config: None,
                    global_cache: GlobalCache::default(),
                    theme_mode: Default::default(),
                    system_theme: None,
                    system_reduces_motion: None,
                    settings: Default::default(),
                    preferences: unresolved_test_preferences(),
                    zoom: ZoomState::default(),
                    worldview_sharing: worldview::Sharing::default(),
                };
                let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
                drop(gui.update(Message::Pane(
                    pane_id,
                    pane::Message::tab(
                        tab_id,
                        tab::Message::Run(AppMessage::View(
                            crate::app::view::Message::ConnectAccount(
                                crate::app::view::ConnectAccountMessage::Init,
                            ),
                        )),
                    ),
                )));
                let pane = gui.panes.get(pane_id).unwrap();
                assert_eq!(pane.tabs.len(), 1);
                assert!(matches!(pane.tabs[0].state, tab::State::App(_)));
                assert_eq!(gui.focus, Some(pane_id));
                assert!(gui.settings.sheet.is_none());
                drop(gui);
                std::fs::remove_dir_all(path).ok();
            })
            .unwrap()
            .join();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    pub(in super::super) fn launcher_gui(root: &CoincubeDirectory) -> GUI {
        let (home, startup) = home::Home::new_for_chain(root.clone(), None);
        drop(startup);
        let pane = pane::Pane::new_with_tab(tab::State::Home(home));
        let (panes, focus) = pane_grid::State::new(pane);
        let receipt = GlobalSettings::load_or_initialize_preferences(root);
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
            settings: Default::default(),
            preferences: PreferencesOwner::new(GlobalSettings::path(root), &receipt),
            zoom: ZoomState::default(),
            worldview_sharing: worldview::Sharing::default(),
        }
    }

    /// P-AppPrefs draws the Launcher's App preferences entry as current
    /// (`.tbtn.on`) only while the sheet is open over that Launcher.
    #[test]
    fn launcher_entry_shows_open_preferences_sheet() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!(
            "tenshu-preferences-entry-state-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        GlobalSettings::load_or_initialize_preferences(&root).unwrap();
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        let open = |gui: &GUI| match &gui.panes.get(pane_id).unwrap().tabs[0].state {
            tab::State::Home(home) => home.app_preferences_open,
            _ => panic!("launcher tab"),
        };
        assert!(!open(&gui));
        let _ = gui.update(Message::Pane(
            pane_id,
            pane::Message::Tab(
                tab_id,
                Box::new(tab::Message::OpenSettings(tab::PreferencesSource::Home)),
            ),
        ));
        assert_eq!(
            gui.settings.sheet.as_ref().map(|s| s.area),
            Some(Area::ThisDevice)
        );
        assert!(open(&gui));
        let _ = gui.update(Message::SettingsSheet(super::Message::Close));
        assert!(gui.settings.sheet.is_none());
        assert!(!open(&gui));

        // Even after visiting Connect, the Launcher activity dock's
        // "Turn off in Settings" link opens Settings › This device › Launcher.
        let _ = gui.update(Message::Pane(
            pane_id,
            pane::Message::Tab(
                tab_id,
                Box::new(tab::Message::OpenSettingsSection(
                    tab::PreferencesSource::Home,
                    Area::Connect,
                    Section::Account,
                )),
            ),
        ));
        assert_eq!(
            gui.settings.sheet.as_ref().map(|s| (s.area, s.section)),
            Some((Area::Connect, Section::Account))
        );
        let _ = gui.update(Message::SettingsSheet(super::Message::Close));
        let _ = gui.update(Message::Pane(
            pane_id,
            pane::Message::Tab(
                tab_id,
                Box::new(tab::Message::OpenSettingsSection(
                    tab::PreferencesSource::Home,
                    Area::ThisDevice,
                    Section::Launcher,
                )),
            ),
        ));
        assert_eq!(
            gui.settings.sheet.as_ref().map(|s| (s.area, s.section)),
            Some((Area::ThisDevice, Section::Launcher))
        );
        let _ = gui.update(Message::SettingsSheet(super::Message::Close));
        assert!(gui.settings.sheet.is_none());
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn background_refresh_does_not_move_preferences_or_disable_controls() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!(
            "tenshu-preferences-refresh-presentation-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        GlobalSettings::load_or_initialize_preferences(&root).unwrap();
        GlobalSettings::save_preference(
            &GlobalSettings::path(&root),
            PreferenceChange::HideBalances(false),
        )
        .unwrap();
        let mut gui = launcher_gui(&root);
        fn inspect(
            scenario: &str,
            model: preferences_view::ViewModel<'_>,
        ) -> crate::app::view::shared::landing::capture::Inspection {
            let page = PreferencesPageState::default();
            crate::app::view::shared::landing::capture::inspect_full_window(
                scenario,
                preferences_view::section_content_with_title("Appearance", &page, model),
                (1024, 768),
                "dark",
                coincube_ui::theme::Theme::dark(),
            )
        }

        let baseline_model = gui.preferences_view_model();
        assert!(!baseline_model.saving);
        assert!(baseline_model.balance_privacy_interactive);
        let baseline_chrome = GUI::privacy_chrome_for(&gui.preferences);
        assert_eq!(
            crate::app::view::nav::shell::balance_privacy_label(baseline_chrome),
            "Hide balances"
        );
        assert!(baseline_chrome.intent().is_some());
        let baseline = inspect("preferences-idle", baseline_model);

        std::thread::sleep(Duration::from_millis(1100));
        let refresh = gui.preferences.begin_refresh_if_due().unwrap();
        assert!(gui.preferences.is_busy());
        assert!(gui.preferences.is_background_refreshing());
        let pending_model = gui.preferences_view_model();
        assert!(!pending_model.saving);
        assert!(pending_model.balance_privacy_interactive);
        let reading_chrome = GUI::privacy_chrome_for(&gui.preferences);
        assert_eq!(reading_chrome, baseline_chrome);
        assert_eq!(
            crate::app::view::nav::shell::balance_privacy_label(reading_chrome),
            "Hide balances"
        );
        let pending = inspect("preferences-background-refresh", pending_model);
        assert_eq!(baseline.text, pending.text);
        assert!(!pending.contains("Saving device preferences"));

        // A click during the read is retained, then becomes the only visible
        // save once the read finishes on the same ordered lane.
        drop(gui.change_preference(PreferenceChange::HideBalances(true)));
        assert!(gui.preferences.is_background_refreshing());
        let queued_model = gui.preferences_view_model();
        assert!(queued_model.saving);
        assert!(!queued_model.balance_privacy_interactive);
        let queued_chrome = GUI::privacy_chrome_for(&gui.preferences);
        assert_eq!(
            crate::app::view::nav::shell::balance_privacy_label(queued_chrome),
            "Saving balance privacy…"
        );
        assert!(queued_chrome.intent().is_none());
        let queued = inspect("preferences-queued-save", queued_model);
        assert!(queued.contains("Saving device preferences"));
        let receipt = GlobalSettings::load_or_initialize_preferences(&root).unwrap();
        let next = gui.update(Message::Preferences(refresh, Ok(receipt)));
        assert!(next.units() > 0);
        assert!(!gui.preferences.is_background_refreshing());
        let saving_model = gui.preferences_view_model();
        assert!(saving_model.saving);
        assert!(!saving_model.balance_privacy_interactive);
        let saving = inspect("preferences-explicit-save", saving_model);
        assert!(saving.contains("Saving device preferences"));

        drop(next);
        gui.preferences = unresolved_test_preferences();
        let _hide = gui
            .preferences
            .begin_save(PreferenceChange::HideBalances(true))
            .unwrap();
        let unresolved_save = gui.preferences_view_model();
        assert!(unresolved_save.saving);
        assert!(!unresolved_save.loading);
        assert!(!unresolved_save.balance_privacy_interactive);
        assert_eq!(
            unresolved_save.balance_privacy,
            crate::app::state::preferences::BalancePrivacy::HiddenLocally
        );
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    fn pin_entry(root: &CoincubeDirectory) -> tab::State {
        let pin = crate::pin_entry::PinEntry::new(
            crate::app::settings::CubeSettings::new(
                "Locked Cube".into(),
                crate::chain::ChainId::Bitcoin,
            ),
            root.path().to_path_buf(),
            crate::pin_entry::PinEntrySuccess::LoadApp {
                datadir: root.clone(),
                config: crate::app::Config::new(false),
                network: bitcoin::Network::Bitcoin,
                internal_bitcoind: None,
                backup: None,
                wallet_settings: None,
                connect_client: None,
            },
            None,
        );
        tab::State::PinEntry(pin)
    }

    #[test]
    fn launcher_sheet_keeps_its_tab_and_routes_a_device_change() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!(
            "tenshu-app-preferences-sheet-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::OpenSettings(tab::PreferencesSource::Home),
            ),
        )));
        assert!(gui.settings.sheet.is_some());
        assert!(gui.overlay_origin_is_current(&gui.settings.sheet.as_ref().unwrap().origin));
        assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, tab_id);

        drop(
            gui.update(Message::SettingsSheet(super::Message::ThisDevice(
                preferences_view::Message::Change(PreferenceChange::LauncherStyle(
                    LauncherStyle::List,
                )),
            ))),
        );
        assert!(gui.preferences.is_busy());

        drop(gui.update(Message::KeyPressed(Key::Escape)));
        assert!(gui.settings.sheet.is_none());
        assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, tab_id);
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn connect_sheet_keeps_launcher_origin_and_closes_on_escape() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        // Measured at about 2 MiB of stack in debug builds; keep Windows headroom.
        let result = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir().join(format!(
                    "tenshu-connect-sheet-origin-{}",
                    uuid::Uuid::new_v4()
                ));
                std::fs::create_dir_all(&path).unwrap();
                let root = CoincubeDirectory::new(path.clone());
                let mut gui = launcher_gui(&root);
                let pane_id = gui.focus.unwrap();
                let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

                drop(gui.update(Message::Pane(
                    pane_id,
                    pane::Message::tab(
                        tab_id,
                        tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                            crate::app::menu::ConnectSubMenu::PlanBilling,
                        ))),
                    ),
                )));
                let sheet = gui
                    .settings
                    .sheet
                    .as_ref()
                    .expect("Settings › Connect mounted");
                assert_eq!(sheet.area, settings_sheet::Area::Connect);
                assert_eq!(sheet.section, settings_sheet::Section::PlanBilling);
                assert!(!sheet.connect.auth_open);
                assert!(gui.overlay_origin_is_current(&sheet.origin));
                assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, tab_id);
                assert!(matches!(
                    &gui.panes.get(pane_id).unwrap().tabs[0].state,
                    tab::State::Home(home) if !home.showing_create_journey()
                ));

                drop(gui.update(Message::SettingsSheet(
                    settings_sheet::Message::SelectSection(settings_sheet::Section::Contacts),
                )));
                let sheet = gui.settings.sheet.as_ref().unwrap();
                assert_eq!(sheet.area, settings_sheet::Area::Connect);
                assert_eq!(sheet.section, settings_sheet::Section::Contacts);
                drop(
                    gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                        ConnectSheetMessage::OpenAuthentication {
                            create_account: true,
                        },
                    ))),
                );
                let sheet = gui.settings.sheet.as_ref().unwrap();
                assert_eq!(sheet.area, settings_sheet::Area::Connect);
                assert_eq!(sheet.section, settings_sheet::Section::Account);
                assert!(sheet.connect.auth_open);
                assert!(matches!(
                    &gui.panes.get(pane_id).unwrap().tabs[0].state,
                    tab::State::Home(home) if matches!(home.connect_account.step,
                        crate::app::state::connect::ConnectFlowStep::Register { .. })
                ));
                drop(gui.update(Message::KeyPressed(Key::Escape)));
                assert!(gui.settings.sheet.is_none());
                assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, tab_id);
                drop(gui);
                std::fs::remove_dir_all(path).ok();
            })
            .unwrap()
            .join();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    fn stale_connect_sheet_discards_queued_account_action() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!(
            "tenshu-connect-sheet-stale-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                    crate::app::menu::ConnectSubMenu::Overview,
                ))),
            ),
        )));
        assert!(gui.settings.sheet.is_some());
        gui.panes.get_mut(pane_id).unwrap().tabs[0].state = pin_entry(&root);
        assert_eq!(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(crate::app::view::ConnectAccountMessage::LogOut),
            )))
            .units(),
            0,
        );
        assert!(gui.settings.sheet.is_none());
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn connect_sheet_plan_cta_and_sections_use_existing_account_loaders() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        // Measured at about 2 MiB of stack in debug builds; keep Windows headroom.
        let result = std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(|| {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir().join(format!(
                    "tenshu-connect-sheet-routing-{}",
                    uuid::Uuid::new_v4()
                ));
                std::fs::create_dir_all(&path).unwrap();
                let root = CoincubeDirectory::new(path.clone());
                let mut gui = launcher_gui(&root);
                let pane_id = gui.focus.unwrap();
                let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
                let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state
                else {
                    unreachable!()
                };
                home.connect_account.user = Some(crate::services::coincube::User {
                    id: 7,
                    email: "shell@example.invalid".into(),
                    email_verified: Some(true),
                    display_name: None,
                });
                home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Dashboard;

                drop(gui.update(Message::Pane(
                    pane_id,
                    pane::Message::tab(
                        tab_id,
                        tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                            crate::app::menu::ConnectSubMenu::Overview,
                        ))),
                    ),
                )));
                let sheet = gui.settings.sheet.as_ref().unwrap();
                assert_eq!(sheet.area, settings_sheet::Area::Connect);
                assert_eq!(sheet.section, settings_sheet::Section::Account);
                drop(
                    gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                        ConnectSheetMessage::Account(
                            crate::app::view::ConnectAccountMessage::OpenPlanBilling,
                        ),
                    ))),
                );
                let sheet = gui.settings.sheet.as_ref().unwrap();
                assert_eq!(sheet.area, settings_sheet::Area::Connect);
                assert_eq!(sheet.section, settings_sheet::Section::PlanBilling);
                let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                    unreachable!()
                };
                assert_eq!(
                    home.connect_account.active_sub,
                    crate::app::menu::ConnectSubMenu::PlanBilling
                );

                drop(gui.update(Message::SettingsSheet(
                    settings_sheet::Message::SelectSection(settings_sheet::Section::Contacts),
                )));
                let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                    unreachable!()
                };
                assert!(home.connect_account.contacts_state.loading);
                assert_eq!(
                    home.connect_account.active_sub,
                    crate::app::menu::ConnectSubMenu::Contacts
                );
                assert!(
                    gui.update(Message::SettingsSheet(
                        settings_sheet::Message::SelectSection(
                            settings_sheet::Section::DevicesSecurity
                        ),
                    ))
                    .units()
                        > 0
                );

                drop(gui);
                std::fs::remove_dir_all(path).ok();
            })
            .unwrap()
            .join();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    fn home_overlay_and_queued_intent_expire_when_unlock_replaces_home() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!(
            "tenshu-preferences-stale-home-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        let open = || {
            Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::OpenSettings(tab::PreferencesSource::Home),
                ),
            )
        };

        drop(gui.update(open()));
        let origin = gui.settings.sheet.as_ref().unwrap().origin.clone();
        gui.panes.get_mut(pane_id).unwrap().tabs[0].state = pin_entry(&root);
        assert!(!gui.overlay_origin_is_current(&origin));
        assert_eq!(
            gui.update(Message::SettingsSheet(super::Message::Close))
                .units(),
            0,
            "a stale close must not focus the Launcher behind PIN entry"
        );
        assert!(gui.settings.sheet.is_none());
        assert_eq!(gui.update(open()).units(), 0);
        assert!(gui.settings.sheet.is_none());
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    fn zoom_key(character: &str, modifiers: keyboard::Modifiers) -> Event {
        let key = keyboard::Key::Character(character.into());
        Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Equal),
            location: keyboard::Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        })
    }

    #[test]
    fn command_plus_minus_and_zero_are_zoom_shortcuts() {
        let command = keyboard::Modifiers::COMMAND;
        for (character, step) in [
            ("=", ZoomStep::In),
            ("+", ZoomStep::In),
            ("-", ZoomStep::Out),
            ("0", ZoomStep::ActualSize),
        ] {
            assert_eq!(
                ignored_shell_key(&zoom_key(character, command), event::Status::Ignored),
                Some(Key::Zoom(step)),
                "{character}"
            );
        }
        // Plain typing and a focused widget's own keys are not shortcuts.
        assert_eq!(
            ignored_shell_key(
                &zoom_key("=", keyboard::Modifiers::empty()),
                event::Status::Ignored
            ),
            None
        );
        assert_eq!(
            ignored_shell_key(&zoom_key("=", command), event::Status::Captured),
            None
        );
    }

    #[test]
    fn zoom_applies_at_once_and_saves_the_last_step_once_the_lane_is_free() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!("tenshu-zoom-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        assert_eq!(gui.scale_factor(), 1.0);

        // Another save holds the lane, so the shortcut cannot save yet.
        let busy = gui
            .preferences
            .begin_save(PreferenceChange::LauncherStyle(LauncherStyle::List))
            .unwrap();
        drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::In))));
        drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::In))));
        assert_eq!(gui.scale_factor(), 1.25, "both steps apply before any save");
        assert!(gui.zoom.notice_until.is_some(), "the pill shows");
        assert_eq!(
            gui.preferences.pending_operation(),
            Some(Operation::Save(PreferenceChange::LauncherStyle(
                LauncherStyle::List
            )))
        );

        // When that save lands, the newest zoom is saved, not the first step.
        let receipt = GlobalSettings::save_preference(
            &busy.root,
            PreferenceChange::LauncherStyle(LauncherStyle::List),
        )
        .unwrap();
        drop(gui.update(Message::Preferences(busy, Ok(receipt))));
        assert_eq!(
            gui.preferences.pending_operation(),
            Some(Operation::Save(PreferenceChange::Zoom(Zoom::from(125))))
        );
        assert_eq!(gui.scale_factor(), 1.25);
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    /// The dock's source menu saves on the same lane as App preferences.
    /// Nothing else the Launcher sends is a device preference: it has no
    /// balances eye, so a hide-balances change from it is dropped.
    #[test]
    fn the_launcher_dock_saves_only_the_activity_source() {
        use crate::app::settings::preferences::NetworkActivitySource;
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path =
            std::env::temp_dir().join(format!("tenshu-dock-source-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        GlobalSettings::load_or_initialize_preferences(&root).unwrap();
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        let from_dock = |change| {
            Message::Pane(
                pane_id,
                pane::Message::Tab(tab_id, Box::new(tab::Message::HomeDevicePreference(change))),
            )
        };

        drop(gui.update(from_dock(PreferenceChange::HideBalances(true))));
        assert_eq!(gui.preferences.pending_operation(), None);

        let local = PreferenceChange::NetworkActivitySource(NetworkActivitySource::LocalNode);
        drop(gui.update(from_dock(local)));
        assert_eq!(
            gui.preferences.pending_operation(),
            Some(Operation::Save(local))
        );
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn a_zoom_save_shows_the_balance_toggle_busy() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!("tenshu-zoom-busy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        // The Launcher draws no eye, but its tab keeps the chrome for the
        // Cube it opens next.
        let launcher_chrome = |gui: &GUI| {
            let pane = gui.panes.get(gui.focus.unwrap()).unwrap();
            assert!(
                matches!(pane.tabs[0].state, tab::State::Home(_)),
                "the launcher starts as Home"
            );
            pane.tabs[0]
                .balance_privacy
                .expect("the shell publishes privacy chrome")
        };
        gui.publish_balance_privacy();
        assert!(launcher_chrome(&gui).interactive);

        drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::In))));
        assert_eq!(
            gui.preferences.pending_operation(),
            Some(Operation::Save(PreferenceChange::Zoom(Zoom::from(110))))
        );
        let chrome = launcher_chrome(&gui);
        assert!(chrome.busy, "the zoom save holds the lane");
        assert!(!chrome.interactive, "a Hide click cannot be refused unseen");
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn a_failed_zoom_save_reverts_only_the_step_it_was_saving() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path =
            std::env::temp_dir().join(format!("tenshu-zoom-failed-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        let save_110 = |gui: &mut GUI| {
            gui.zoom.pending = Some(Zoom::from(110));
            gui.preferences
                .begin_save(PreferenceChange::Zoom(Zoom::from(110)))
                .unwrap()
        };

        // The step being saved fails: the zoom goes back to the saved 100%.
        let request = save_110(&mut gui);
        drop(gui.update(Message::Preferences(request, Err("disk full".to_string()))));
        assert_eq!(gui.zoom.pending, None);
        assert_eq!(gui.scale_factor(), 1.0);

        // A newer step pressed during the failed save stays and is saved next.
        let request = save_110(&mut gui);
        drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::In))));
        assert_eq!(gui.scale_factor(), 1.25);
        drop(gui.update(Message::Preferences(request, Err("disk full".to_string()))));
        assert_eq!(gui.scale_factor(), 1.25);
        assert_eq!(
            gui.preferences.pending_operation(),
            Some(Operation::Save(PreferenceChange::Zoom(Zoom::from(125))))
        );
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn the_saved_window_size_is_recorded_at_actual_size() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path =
            std::env::temp_dir().join(format!("tenshu-zoom-window-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        gui.window_config = Some(WindowConfig {
            width: 1440.0,
            height: 900.0,
        });
        gui.zoom.pending = Some(Zoom::from(125));

        // At 125% iced reports a 1440 x 900 window as 1152 x 720.
        drop(gui.update(Message::WindowSize(Size::new(1152.0, 720.0))));
        let saved = gui.window_config.clone().unwrap();
        assert_eq!((saved.width, saved.height), (1440.0, 900.0));
        // Restoring it asks iced for the same window in zoomed units.
        assert_eq!(
            gui.zoomed(Size::new(saved.width, saved.height)),
            Size::new(1152.0, 720.0)
        );
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn zoom_stops_at_the_first_and_last_step() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!("tenshu-zoom-ends-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        for _ in 0..10 {
            drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::Out))));
        }
        assert_eq!(gui.scale_factor(), 0.8);
        for _ in 0..10 {
            drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::In))));
        }
        assert_eq!(gui.scale_factor(), 1.5);
        drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::ActualSize))));
        assert_eq!(gui.scale_factor(), 1.0);
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn a_laptop_screen_caps_the_zoom_at_what_it_lays_out_at_full_width() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!("tenshu-zoom-cap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        // A 1440-point laptop, reported at 100%.
        drop(gui.update(Message::ScreenSize(
            Some(Size::new(1440.0, 900.0)),
            Zoom::ACTUAL_SIZE,
        )));
        assert_eq!(gui.zoom.screen_width, Some(1440.0));
        for _ in 0..10 {
            drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::In))));
        }
        assert_eq!(gui.scale_factor(), 1.25, "150% would leave 960 points");
        // The Zoom row cannot pick it either.
        drop(gui.change_preference(PreferenceChange::Zoom(Zoom::LARGEST)));
        assert_eq!(gui.current_zoom(), Zoom::from(125));
        assert_eq!(gui.preferences_view_model().max_zoom, Some(Zoom::from(125)));
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn a_zoom_saved_on_a_larger_screen_reads_as_the_largest_that_fits() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path =
            std::env::temp_dir().join(format!("tenshu-zoom-saved-cap-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        gui.zoom.pending = Some(Zoom::LARGEST);
        assert_eq!(
            gui.scale_factor(),
            1.5,
            "uncapped until the screen is known"
        );
        gui.zoom.screen_width = Some(1440.0);
        assert_eq!(gui.scale_factor(), 1.25);
        gui.zoom.screen_width = Some(2560.0);
        assert_eq!(gui.scale_factor(), 1.5, "back on the monitor, unchanged");
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn a_screen_size_asked_at_another_zoom_is_asked_again() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!("tenshu-zoom-stale-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        gui.window_id = Some(Id::unique());
        gui.zoom.pending = Some(Zoom::from(125));
        // Asked at 110%, measured at 125% on a 1440-point laptop: 1152 x 1.1
        // would read as 1267 points and cap the zoom at 110%.
        drop(gui.update(Message::ScreenSize(
            Some(Size::new(1152.0, 720.0)),
            Zoom::from(110),
        )));
        assert_eq!(gui.zoom.screen_width, None);
        assert_eq!(gui.current_zoom(), Zoom::from(125));
        // f32 scaling leaves a 1536-point screen a hair short of 150%.
        gui.zoom.pending = Some(Zoom::from(90));
        drop(gui.update(Message::ScreenSize(
            Some(Size::new(1706.6665, 960.0)),
            Zoom::from(90),
        )));
        assert_eq!(gui.zoom.screen_width, Some(1536.0));
        assert_eq!(gui.max_zoom(), Zoom::LARGEST);
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn the_minimum_window_lays_pages_out_at_least_1024_points_wide() {
        for percent in [80, 90, 100, 110, 125, 150] {
            let zoom = Zoom::from(percent);
            let laid_out = GUI::min_window_size(zoom);
            let screen = laid_out * zoom.factor();
            assert!(
                laid_out.width >= Zoom::LAYOUT_MIN_WIDTH - 0.01,
                "{}%: {:?}",
                percent,
                laid_out
            );
            // Never smaller on screen than the 1024 x 768 window of 100%.
            assert!(
                screen.width >= 1024.0 - 0.01 && (screen.height - 768.0).abs() < 0.01,
                "{}%: {:?}",
                percent,
                screen
            );
        }
        assert_eq!(
            GUI::min_window_size(Zoom::from(125)) * 1.25,
            Size::new(1280.0, 768.0)
        );
    }

    #[test]
    fn the_minimum_window_follows_the_zoom_once_the_screen_is_known() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path =
            std::env::temp_dir().join(format!("tenshu-zoom-min-size-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        gui.window_id = Some(Id::unique());
        drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::In))));
        assert_eq!(gui.zoom.min_size_for, None, "main.rs's minimum stands");
        drop(gui.update(Message::ScreenSize(
            Some(Size::new(1309.0, 818.0)),
            Zoom::from(110),
        )));
        assert_eq!(gui.zoom.min_size_for, Some(Zoom::from(110)));
        drop(gui.update(Message::KeyPressed(Key::Zoom(ZoomStep::In))));
        assert_eq!(gui.zoom.min_size_for, Some(Zoom::from(125)));
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn worldview_voice_notice_follows_only_a_changed_accepted_save() {
        use coincube_ui::theme::WorldviewMode;

        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let directory =
            std::env::temp_dir().join(format!("tenshu-worldview-voice-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let root = CoincubeDirectory::new(directory.clone());
        let mut gui = launcher_gui(&root);
        let pane = gui.focus.unwrap();
        let tab = gui.panes.get(pane).unwrap().tabs[0].id;
        drop(gui.update(Message::Pane(
            pane,
            pane::Message::tab(
                tab,
                tab::Message::OpenSettings(tab::PreferencesSource::Home),
            ),
        )));
        assert_eq!(gui.preferences_view_model().worldview_changed, None);

        let change = PreferenceChange::Worldview(WorldviewMode::Luke);
        let failed = gui.preferences.begin_save(change).unwrap();
        drop(gui.update(Message::Preferences(failed, Err("disk full".into()))));
        assert_eq!(gui.preferences_view_model().worldview_changed, None);
        assert_eq!(gui.worldview(), WorldviewMode::Samurai);

        let request = gui.preferences.begin_save(change).unwrap();
        let receipt = GlobalSettings::save_preference(&request.root, change).unwrap();
        drop(gui.update(Message::Preferences(request, Ok(receipt))));
        assert_eq!(
            gui.preferences_view_model().worldview_changed,
            Some(WorldviewMode::Luke)
        );
        assert_eq!(gui.worldview(), WorldviewMode::Luke);
        drop(gui.close_settings_sheet());
        assert_eq!(gui.preferences_view_model().worldview_changed, None);
        drop(gui);
        std::fs::remove_dir_all(directory).ok();
    }

    /// The turning Cube follows each tab's motion preference, so every tab,
    /// and every tab opened later, must hear when it changes: from the saved
    /// Motion preference or from the system's setting, not only from a
    /// theme change.
    #[test]
    fn the_motion_preference_reaches_every_tab_and_new_ones() {
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!(
            "tenshu-preferences-motion-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let request = gui.preferences.begin_initialize().unwrap();
        let receipt = GlobalSettings::load_or_initialize_preferences(&root).unwrap();
        drop(gui.update(Message::Preferences(request, Ok(receipt))));
        let tabs = |gui: &GUI| -> Vec<bool> {
            gui.panes
                .iter()
                .flat_map(|(_, pane)| pane.tabs.iter().map(|tab| tab.reduce_motion))
                .collect()
        };
        assert_eq!(tabs(&gui), [false]);

        // Motion follows the system setting; there is no in-app override.
        gui.observe_system_motion(Some(true));
        assert_eq!(tabs(&gui), [true], "the system asked for reduced motion");
        gui.observe_system_motion(Some(false));
        assert_eq!(tabs(&gui), [false]);
        gui.observe_system_motion(Some(true));

        // A tab added afterwards starts with it.
        let (home, startup) = home::Home::new_for_chain(root.clone(), None);
        drop(startup);
        gui.panes
            .get_mut(pane_id)
            .unwrap()
            .add_tabs(vec![tab::Tab::new(9, tab::State::Home(home))], 0);
        assert_eq!(
            tabs(&gui),
            [true, true],
            "a new tab carries the system setting"
        );
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }

    #[test]
    fn ordinary_refresh_and_display_edits_preserve_the_home_section() {
        // GUI updates reach teardown paths that close the process-global session.
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path = std::env::temp_dir().join(format!(
            "tenshu-preferences-refresh-section-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0];
        let tab::State::Home(home) = &mut tab.state else {
            panic!("the launcher starts as Home");
        };
        drop(home.update(home::Message::Checked {
            for_chain: crate::chain::ChainId::Bitcoin,
            res: Ok(home::State::NoCube { create_cube: false }),
        }));
        drop(home.update(home::Message::View(home::ViewMessage::ShowRestoreHub)));
        assert!(home.showing_restore_hub());

        let request = gui.preferences.begin_initialize().unwrap();
        let receipt = GlobalSettings::load_or_initialize_preferences(&root).unwrap();
        drop(gui.update(Message::Preferences(request, Ok(receipt))));
        let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
            panic!("refresh replaced Home");
        };
        assert!(home.showing_restore_hub());

        for change in [PreferenceChange::LauncherStyle(LauncherStyle::List)] {
            let request = gui.preferences.begin_save(change).unwrap();
            let receipt = GlobalSettings::save_preference(&request.root, change).unwrap();
            drop(gui.update(Message::Preferences(request, Ok(receipt))));
            let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                panic!("display edit replaced Home");
            };
            assert!(home.showing_restore_hub());
        }
        drop(gui);
        std::fs::remove_dir_all(path).ok();
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;
    use crate::app::state::connect::{ConnectAccountPanel, ConnectFlowStep};
    use crate::gui::tab;
    use crate::services::coincube::User;

    fn test_origin() -> OverlayOrigin {
        let pane = iced::widget::pane_grid::State::new(()).1;
        OverlayOrigin {
            pane,
            tab_id: 1,
            source: tab::PreferencesSource::Home,
            focus: None,
        }
    }

    fn signed_out_panel() -> ConnectAccountPanel {
        let mut acct = ConnectAccountPanel::new();
        acct.step = ConnectFlowStep::Login {
            email: String::new(),
            loading: false,
        };
        acct
    }

    fn signed_in_panel() -> ConnectAccountPanel {
        let mut acct = ConnectAccountPanel::new();
        acct.user = Some(User {
            id: 7,
            email: "alex@example.test".into(),
            email_verified: Some(true),
            display_name: Some("Alex".into()),
        });
        acct.step = ConnectFlowStep::Dashboard;
        acct
    }

    fn render_labels(
        sheet: &SettingsSheet,
        acct: &ConnectAccountPanel,
        live_updates: Option<ConnectionStatus>,
    ) -> Vec<String> {
        use iced::advanced::widget::operation::Operation;
        use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
        for bytes in [
            font::REGULAR_BYTES,
            font::MEDIUM_BYTES,
            font::SEMIBOLD_BYTES,
            font::BOLD_BYTES,
            font::BOOTSTRAP_ICONS_BYTE,
        ] {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(std::borrow::Cow::Borrowed(bytes));
        }
        let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        ))
        .expect("software renderer");
        let mut element = view(
            sheet,
            Default::default(),
            ConnectModel {
                account: Some(acct),
                live_updates,
            },
            None,
        );
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1040.0, 744.0)),
        );
        #[derive(Default)]
        struct CollectText(Vec<String>);
        impl Operation for CollectText {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _id: Option<&Id>, _bounds: iced::Rectangle, text: &str) {
                self.0.push(text.to_string());
            }
        }
        let mut collect = CollectText::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut collect);
        collect.0
    }

    fn open_connect_sheet(place: Place) -> SettingsSheet {
        let mut memory = AreaMemory::default();
        SettingsSheet::open_at(
            test_origin(),
            place,
            &mut memory,
            Some(Area::Connect),
            Default::default(),
        )
    }

    #[test]
    fn signed_out_account_shows_the_sign_in_prompt() {
        let sheet = open_connect_sheet(Place::Launcher);
        let acct = signed_out_panel();
        let labels = render_labels(&sheet, &acct, None);
        assert!(labels.iter().any(|l| l == "Account"), "{:?}", labels);
        assert!(labels.iter().any(|l| l == "Sign in"), "{:?}", labels);
        assert!(labels.iter().any(|l| l == "Create account"), "{:?}", labels);
        assert!(
            !labels.iter().any(|l| l == "Sign in to see this"),
            "Account shows the sign-in prompt, not the section gate: {:?}",
            labels
        );
    }

    #[test]
    fn signed_out_sections_say_sign_in_to_see_this() {
        let acct = signed_out_panel();
        for section in [
            Section::PlanBilling,
            Section::Contacts,
            Section::DevicesSecurity,
            Section::RecoveryServices,
        ] {
            let mut sheet = open_connect_sheet(Place::Launcher);
            sheet.select_section(section);
            let labels = render_labels(&sheet, &acct, None);
            assert!(
                labels.iter().any(|l| l == "Sign in to see this"),
                "{:?} should say 'Sign in to see this': {:?}",
                section,
                labels
            );
            assert!(
                labels.iter().any(|l| l == "Sign in"),
                "{:?} should offer a Sign in action: {:?}",
                section,
                labels
            );
        }
    }

    #[test]
    fn account_shows_this_computer_live_updates() {
        let sheet = open_connect_sheet(Place::Cube("cube-1".into()));
        let acct = signed_in_panel();
        let labels = render_labels(&sheet, &acct, Some(ConnectionStatus::Connected));
        let heading = labels
            .iter()
            .position(|l| l == "This computer")
            .expect("This computer group heading");
        let row = labels
            .iter()
            .position(|l| l == "Live updates")
            .expect("Live updates row");
        assert!(
            heading < row,
            "Live updates should sit under This computer: {:?}",
            labels
        );
        assert!(
            labels.iter().any(|l| l == "On"),
            "Connected stream should show 'On': {:?}",
            labels
        );
    }

    #[test]
    fn sign_out_sits_above_delete_account() {
        let sheet = open_connect_sheet(Place::Launcher);
        let acct = signed_in_panel();
        let labels = render_labels(&sheet, &acct, None);
        let sign_out = labels
            .iter()
            .position(|l| l == "Sign out…")
            .expect("Sign out… button");
        let delete_account = labels
            .iter()
            .position(|l| l == "Delete account")
            .expect("Delete account group");
        assert!(
            sign_out < delete_account,
            "Sign out… must sit above Delete account: {:?}",
            labels
        );
    }

    #[test]
    fn sign_in_steps_run_inside_account_in_the_shared_frame() {
        let mut sheet = open_connect_sheet(Place::Launcher);
        sheet.connect.auth_open = true;
        let acct = signed_out_panel();
        let labels = render_labels(&sheet, &acct, None);
        // The shared Settings frame (toggle + Connect left menu) stays mounted
        // while sign-in steps run inside Account.
        assert!(labels.iter().any(|l| l == "Settings"), "{:?}", labels);
        assert!(labels.iter().any(|l| l == "Plan & billing"), "{:?}", labels);
        assert!(
            labels.iter().any(|l| l == "Recovery services"),
            "{:?}",
            labels
        );
        assert!(labels.iter().any(|l| l == "Email"), "{:?}", labels);
        assert!(labels.iter().any(|l| l == "Token"), "{:?}", labels);

        // Submitting email (`Login { loading: true }`) and the post-OTP duress
        // check (`CheckingDuress { status: Checking }`) must stay in the inline
        // auth flow rather than falling back to the generic session loader.
        let mut loading_login = signed_out_panel();
        loading_login.step = ConnectFlowStep::Login {
            email: "alex@example.test".into(),
            loading: true,
        };
        let loading_labels = render_labels(&sheet, &loading_login, None);
        assert!(
            loading_labels.iter().any(|l| l == "Token"),
            "Login loading state must keep the inline auth stepper: {:?}",
            loading_labels
        );

        let mut checking_duress = signed_out_panel();
        checking_duress.step = ConnectFlowStep::CheckingDuress {
            status: crate::app::state::connect::DuressGateStatus::Checking,
        };
        let checking_labels = render_labels(&sheet, &checking_duress, None);
        assert!(
            checking_labels.iter().any(|l| l == "Done"),
            "CheckingDuress must keep the inline auth stepper: {:?}",
            checking_labels
        );
    }

    #[test]
    fn unverified_session_takes_precedence_over_auth_open() {
        let mut sheet = open_connect_sheet(Place::Launcher);
        sheet.connect.auth_open = true;
        let mut acct = signed_out_panel();
        acct.unverified = Some(crate::app::state::connect::account::UnverifiedSession {
            email: "alex@example.test".into(),
            trouble: crate::services::connect::grpc::trouble::Trouble::Offline,
            attempts: 1,
        });
        let labels = render_labels(&sheet, &acct, None);
        assert!(
            labels.iter().any(|l| l == "No internet connection"),
            "Unverified offline notice must not be shadowed by auth_open: {:?}",
            labels
        );
    }

    #[test]
    fn inactive_live_updates_shows_unavailable_instead_of_connecting() {
        let sheet = open_connect_sheet(Place::Cube("cube-1".into()));
        let acct = signed_in_panel();
        let labels = render_labels(&sheet, &acct, Some(ConnectionStatus::Inactive));
        assert!(
            labels.iter().any(|l| l == "Unavailable"),
            "Inactive stream should render Unavailable: {:?}",
            labels
        );
        assert!(
            !labels.iter().any(|l| l == "Connecting…"),
            "Inactive stream must not render Connecting…: {:?}",
            labels
        );
    }

    #[test]
    fn reselecting_account_preserves_inline_auth_in_login_and_register() {
        let mut sheet = open_connect_sheet(Place::Launcher);
        sheet.connect.auth_open = true;
        sheet.select_connect_section(ConnectSheetSection::Account, false);
        assert!(
            sheet.connect.auth_open,
            "reselecting Account via select_connect_section must keep inline auth open"
        );
        sheet.select_section(Section::Account);
        assert!(
            sheet.connect.auth_open,
            "reselecting Account via select_section must keep inline auth open"
        );

        let mut login = signed_out_panel();
        login.step = ConnectFlowStep::Login {
            email: "alex@example.test".into(),
            loading: false,
        };
        let login_labels = render_labels(&sheet, &login, None);
        assert!(
            login_labels.iter().any(|l| l == "Email"),
            "inline Login form must stay mounted after Account reselect: {:?}",
            login_labels
        );

        let mut register = signed_out_panel();
        register.step = ConnectFlowStep::Register {
            email: "alex@example.test".into(),
            loading: false,
        };
        let register_labels = render_labels(&sheet, &register, None);
        assert!(
            register_labels.iter().any(|l| l == "Email"),
            "inline Register form must stay mounted after Account reselect: {:?}",
            register_labels
        );

        // Switching to a different Connect section still closes inline auth.
        sheet.select_connect_section(ConnectSheetSection::Contacts, false);
        assert_eq!(sheet.section, Section::Contacts);
        assert!(!sheet.connect.auth_open);
    }
}

#[cfg(test)]
mod connect_opener_tests {
    use super::this_device_tests::launcher_gui;
    use super::*;
    use crate::app::menu::ConnectSubMenu;
    use crate::app::message::Message as AppMessage;
    use crate::app::view::Message as ViewMessage;
    use crate::dir::CoincubeDirectory;
    use crate::gui::{pane, tab, Config, GlobalCache, Key, Message, ZoomState, GUI};
    use crate::home;

    fn with_runtime(name: &'static str, body: impl FnOnce(&std::path::Path) + Send + 'static) {
        let name = name.to_owned();
        std::thread::Builder::new()
            .name(name.clone())
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let _guard = crate::app::session::test_guard();
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let _enter = runtime.enter();
                let path = std::env::temp_dir().join(format!("{}-{}", name, uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&path).unwrap();
                body(&path);
                std::fs::remove_dir_all(&path).ok();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn cube_gui(path: &std::path::Path, signed_in: bool) -> (GUI, iced::widget::pane_grid::Pane) {
        let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
        if signed_in {
            crate::app::shell_tests::signed_in_connect_for_shell(&mut app);
            app.cache_mut().connect_authenticated = true;
            app.cache_mut().sidebar_connect_signed_in = true;
        }
        let pane = pane::Pane::new_with_tab(tab::State::App(app));
        let (panes, pane_id) = iced::widget::pane_grid::State::new(pane);
        let gui = GUI {
            panes,
            focus: Some(pane_id),
            config: Config::new(CoincubeDirectory::new(path.to_path_buf()), None),
            window_id: None,
            window_init: None,
            window_config: None,
            global_cache: GlobalCache::default(),
            theme_mode: Default::default(),
            system_theme: None,
            system_reduces_motion: None,
            settings: Default::default(),
            preferences: super::super::unresolved_test_preferences(),
            zoom: ZoomState::default(),
            worldview_sharing: super::super::worldview::Sharing::default(),
        };
        (gui, pane_id)
    }

    #[test]
    fn sign_in_and_switch_account_open_settings_at_connect() {
        with_runtime("cdsk64-sign-in-and-switch", |path| {
            let (mut gui, pane_id) = cube_gui(path, true);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

            for msg in [
                ViewMessage::OpenConnectSignIn,
                ViewMessage::OpenConnectSwitchAccount,
            ] {
                if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state
                {
                    app.cache_mut().connect_panel_open = true;
                }
                drop(gui.update(Message::Pane(
                    pane_id,
                    pane::Message::tab(tab_id, tab::Message::Run(AppMessage::View(msg))),
                )));
                let sheet = gui.settings.sheet.as_ref().expect("Settings sheet opened");
                assert_eq!(sheet.area, Area::Connect);
                assert_eq!(sheet.section, Section::Account);
                assert_eq!(sheet.origin.tab_id, tab_id);
                if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                    assert!(
                        !app.cache().connect_panel_open,
                        "opening Settings › Connect must close the top-bar Connect popover"
                    );
                }
                drop(gui.update(Message::KeyPressed(Key::Escape)));
                assert!(gui.settings.sheet.is_none());
            }

            // Pane-level bubble also lands on Settings › Connect › Account.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::View(pane::ViewMessage::OpenConnectSignIn),
            )));
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Pane OpenConnectSignIn opens Settings › Connect");
            assert_eq!(sheet.area, Area::Connect);
            assert_eq!(sheet.section, Section::Account);
            drop(gui.update(Message::KeyPressed(Key::Escape)));

            // An unfocused tab cannot open Settings or mutate its own connect_panel_open.
            let (mut bg_app, _) = crate::app::shell_tests::bitcoin_app(path);
            bg_app.cache_mut().connect_panel_open = true;
            let bg_tab_id = 99;
            gui.panes
                .get_mut(pane_id)
                .unwrap()
                .tabs
                .push(tab::Tab::new(bg_tab_id, tab::State::App(bg_app)));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    bg_tab_id,
                    tab::Message::Run(AppMessage::View(ViewMessage::OpenConnectSwitchAccount)),
                ),
            )));
            assert!(gui.settings.sheet.is_none());
            let tab::State::App(bg_app) = &gui.panes.get(pane_id).unwrap().tabs[1].state else {
                unreachable!()
            };
            assert!(bg_app.cache().connect_panel_open);
        });
    }

    #[test]
    fn launcher_connect_entry_opens_settings_at_connect() {
        with_runtime("cdsk64-launcher-connect-entry", |path| {
            let root = CoincubeDirectory::new(path.to_path_buf());
            let mut gui = launcher_gui(&root);
            let pane_id = gui.focus.unwrap();
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                        ConnectSubMenu::Overview,
                    ))),
                ),
            )));
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Launcher connect_entry opens Settings › Connect");
            assert_eq!(sheet.area, Area::Connect);
            assert_eq!(sheet.section, Section::Account);
            assert_eq!(sheet.place, Place::Launcher);
            assert!(matches!(
                &gui.panes.get(pane_id).unwrap().tabs[0].state,
                tab::State::Home(home) if !home.showing_create_journey()
            ));
        });
    }

    #[test]
    fn in_cube_connect_links_open_settings_at_connect() {
        with_runtime("cdsk64-in-cube-connect-links", |path| {
            let (mut gui, pane_id) = cube_gui(path, false);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

            // Signed-out links: Connections › Sign in, Recovery Kit › Sign in,
            // sign_in_prompt, Vault signing NeedsSignIn, and top-bar Connect chip
            // all emit OpenConnectSignIn.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(ViewMessage::OpenConnectSignIn)),
                ),
            )));
            let sheet = gui.settings.sheet.as_ref().expect("Settings › Connect");
            assert_eq!(sheet.area, Area::Connect);
            assert_eq!(sheet.section, Section::Account);
            drop(gui.update(Message::SettingsSheet(super::Message::Close)));
            assert!(gui.settings.sheet.is_none());

            // Signed-in links: Connections › Manage in Connect, top-bar Connect
            // menu › Connect account, and Vault signing NeedsAccountSwitch emit
            // OpenConnectSwitchAccount.
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                crate::app::shell_tests::signed_in_connect_for_shell(app);
                app.cache_mut().connect_authenticated = true;
            }
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(ViewMessage::OpenConnectSwitchAccount)),
                ),
            )));
            let sheet = gui.settings.sheet.as_ref().expect("Settings › Connect");
            assert_eq!(sheet.area, Area::Connect);
            assert_eq!(sheet.section, Section::Account);
        });
    }

    #[test]
    fn plan_links_open_plan_and_billing() {
        with_runtime("cdsk64-plan-links", |path| {
            // In-Cube plan openers: OpenPlanBilling, Compare plans, View plans.
            let (mut gui, pane_id) = cube_gui(path, true);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            for msg in [
                ViewMessage::OpenPlanBilling,
                ViewMessage::OpenPlanBillingFrom(
                    crate::app::view::settings::general::RECOVERY_ALERTS_VIEW_PLANS_ID,
                ),
                ViewMessage::OpenPlanBillingFrom(
                    crate::app::view::settings::general::ESCROW_VIEW_PLANS_ID,
                ),
            ] {
                drop(gui.update(Message::Pane(
                    pane_id,
                    pane::Message::tab(tab_id, tab::Message::Run(AppMessage::View(msg))),
                )));
                let sheet = gui.settings.sheet.as_ref().expect("Settings › Connect");
                assert_eq!(sheet.area, Area::Connect);
                assert_eq!(sheet.section, Section::PlanBilling);
                drop(gui.update(Message::SettingsSheet(super::Message::Close)));
            }

            // Pane-level OpenPlanBilling also opens Plan & billing.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::View(pane::ViewMessage::OpenPlanBilling),
            )));
            let sheet = gui.settings.sheet.as_ref().expect("Settings › Connect");
            assert_eq!(sheet.area, Area::Connect);
            assert_eq!(sheet.section, Section::PlanBilling);
            drop(gui.update(Message::SettingsSheet(super::Message::Close)));

            // Launcher Upgrade plan / Plan & Billing link opens Plan & billing.
            let root = CoincubeDirectory::new(path.to_path_buf());
            let mut launcher = launcher_gui(&root);
            let pane_id = launcher.focus.unwrap();
            let tab_id = launcher.panes.get(pane_id).unwrap().tabs[0].id;
            drop(launcher.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                        ConnectSubMenu::PlanBilling,
                    ))),
                ),
            )));
            let sheet = launcher
                .settings
                .sheet
                .as_ref()
                .expect("Launcher Plan & billing");
            assert_eq!(sheet.area, Area::Connect);
            assert_eq!(sheet.section, Section::PlanBilling);
        });
    }
}

#[cfg(test)]
mod cube_area_tests {
    use super::*;
    use crate::app::view::Message as ViewMessage;
    use crate::dir::CoincubeDirectory;
    use crate::gui::{pane, tab, Config, GlobalCache, Message, ZoomState, GUI};

    fn with_runtime(name: &'static str, body: impl FnOnce(&std::path::Path) + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let _guard = rt.enter();
                let path = std::env::temp_dir().join(format!("{}-{}", name, uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&path).unwrap();
                body(&path);
                std::fs::remove_dir_all(&path).ok();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn gui_with_app(
        path: &std::path::Path,
        app: crate::app::App,
    ) -> (GUI, iced::widget::pane_grid::Pane) {
        let pane = pane::Pane::new_with_tab(tab::State::App(app));
        let (panes, pane_id) = iced::widget::pane_grid::State::new(pane);
        let gui = GUI {
            panes,
            focus: Some(pane_id),
            config: Config::new(CoincubeDirectory::new(path.to_path_buf()), None),
            window_id: None,
            window_init: None,
            window_config: None,
            global_cache: GlobalCache::default(),
            theme_mode: Default::default(),
            system_theme: None,
            system_reduces_motion: None,
            settings: Default::default(),
            preferences: super::super::unresolved_test_preferences(),
            zoom: ZoomState::default(),
            worldview_sharing: super::super::worldview::Sharing::default(),
        };
        (gui, pane_id)
    }

    fn rendered_texts<'a, M>(mut element: Element<'a, M>) -> Vec<String> {
        use iced::advanced::widget::operation::Operation;
        use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
        let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        ))
        .expect("software renderer");
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1440.0, 900.0)),
        );
        #[derive(Default)]
        struct CollectText(Vec<String>);
        impl Operation for CollectText {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _id: Option<&Id>, _bounds: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }
        }
        let mut texts = CollectText::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut texts);
        texts.0
    }

    #[test]
    fn spark_is_hidden_on_testnet4() {
        with_runtime("cdsk65-spark-hidden-testnet4", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            app.cache_mut().network = coincube_core::miniscript::bitcoin::Network::Testnet4;
            app.cache_mut().fiat_chain = crate::chain::ChainId::Testnet4;

            let capabilities = app.settings_capabilities();
            assert!(!capabilities.spark_available);
            let place = Place::Cube(app.cube_settings().id.clone());
            let items = toggle_items_for(&place, capabilities);
            assert!(
                !items.contains(&ToggleItem::Area(Area::Spark)),
                "Testnet4 toggle must hide Spark: {:?}",
                items
            );
            assert!(items.contains(&ToggleItem::Area(Area::Cube)));
            assert!(items.contains(&ToggleItem::Area(Area::Vault)));

            let (mut gui, _pane_id) = gui_with_app(path, app);
            drop(gui.open_settings_sheet(None));
            let sheet = gui.settings.sheet.as_ref().expect("Settings opened");
            assert_eq!(sheet.area, Area::Cube);
            assert!(!sheet.capabilities.spark_available);

            // Attempting to select Spark on Testnet4 is refused.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Spark,
                ))),
            );
            assert_eq!(gui.settings.sheet.as_ref().unwrap().area, Area::Cube);

            // The rendered header toggle omits Spark while keeping Cube and Vault.
            let texts = rendered_texts(gui.view());
            assert!(texts.iter().any(|t| t == "Cube"));
            assert!(texts.iter().any(|t| t == "Vault"));
            assert!(
                !texts.iter().any(|t| t == "Spark"),
                "Spark must not appear in Testnet4 Settings sheet: {:?}",
                texts
            );
        });
    }

    #[test]
    fn vault_without_a_vault_offers_set_up_vault() {
        with_runtime("cdsk65-vault-empty-state", |path| {
            let app = crate::app::shell_tests::vaultless_bitcoin_app(path);
            assert!(!app.has_vault());
            let (mut gui, _pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            let sheet = gui.settings.sheet.as_ref().expect("Settings stays open");
            assert_eq!(sheet.area, Area::Vault);
            assert!(!sheet.capabilities.has_vault);

            let texts = rendered_texts(gui.view());
            assert!(
                texts.iter().any(|t| t == "Set up Vault"),
                "Vault area without a Vault must offer Set up Vault: {:?}",
                texts
            );

            // Pressing Set up Vault closes Settings so the setup flow can take over.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::SetupVault,
            ))));
            assert!(
                gui.settings.sheet.is_none(),
                "Set up Vault must close the Settings sheet"
            );
        });
    }

    #[test]
    fn cube_menu_has_no_connections_section() {
        let labels = |area: Area, caps: CubeCapabilities| -> Vec<&'static str> {
            area.sections_for_capabilities(false, caps)
                .into_iter()
                .map(Section::label)
                .collect()
        };

        let mut full_caps = CubeCapabilities {
            spark_available: true,
            has_vault: true,
            has_mobile_key: true,
            ai_access_enabled: true,
            members_enabled: false,
        };
        let cube_with_ai = labels(Area::Cube, full_caps);
        assert_eq!(
            cube_with_ai,
            [
                "Display & appearance",
                "Backup & protection",
                "Payment checks",
                "AI access",
                "Data & exports",
            ]
        );
        assert!(!cube_with_ai.contains(&"Connections"));

        full_caps.ai_access_enabled = false;
        let cube_without_ai = labels(Area::Cube, full_caps);
        assert_eq!(
            cube_without_ai,
            [
                "Display & appearance",
                "Backup & protection",
                "Payment checks",
                "Data & exports",
            ]
        );
        assert!(!cube_without_ai.contains(&"Connections"));

        assert_eq!(
            labels(Area::Spark, full_caps),
            ["Balances & conversion", "Lightning address", "Connections"]
        );
        assert_eq!(
            labels(Area::Vault, full_caps),
            [
                "Wallet & signers",
                "Node",
                "Mobile",
                "Connections",
                "Data & exports",
            ]
        );

        let no_mobile_caps = CubeCapabilities {
            has_mobile_key: false,
            ..full_caps
        };
        assert_eq!(
            labels(Area::Vault, no_mobile_caps),
            ["Wallet & signers", "Node", "Connections", "Data & exports"]
        );
    }

    #[test]
    fn each_section_shows_its_title() {
        with_runtime("cdsk65-each-section-shows-its-title", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            app.cache_mut().ai_access_server_enabled = true;
            let (mut gui, _pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            for area in [Area::Cube, Area::Spark, Area::Vault] {
                drop(gui.update(Message::SettingsSheet(super::Message::SelectArea(area))));
                let visible = gui.settings.sheet.as_ref().unwrap().visible_sections(false);
                assert!(!visible.is_empty(), "{:?} must have sections", area);
                for section in visible {
                    drop(
                        gui.update(Message::SettingsSheet(super::Message::SelectSection(
                            section,
                        ))),
                    );
                    let sheet = gui.settings.sheet.as_ref().unwrap();
                    assert_eq!(sheet.area, area);
                    assert_eq!(sheet.section, section);
                    let content_texts = rendered_texts(view(
                        sheet,
                        gui.preferences_view_model(),
                        gui.connect_settings_model(&sheet.origin),
                        gui.cube_settings_view(&sheet.origin, sheet),
                    ));
                    // The section title appears in the left menu AND at the top of
                    // the content column, so it must render at least twice.
                    let count = content_texts
                        .iter()
                        .filter(|t| t.as_str() == section.label())
                        .count();
                    assert!(
                        count >= 2,
                        "expected {:?} › {:?} ({}) to show in both left menu and content title, found {} in {:?}",
                        area,
                        section,
                        section.label(),
                        count,
                        content_texts
                    );
                }
            }
        });
    }

    #[test]
    fn intra_cube_section_switch_interrupts_descriptor_and_seed_phrase() {
        with_runtime("cdsk65-intra-cube-interrupt", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            app.cache_mut().ai_access_server_enabled = true;
            let (mut gui, pane_id) = gui_with_app(path, app);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );

            // Open the Vault descriptor step inside Backup & protection, then switch
            // to Display & appearance: interrupt() must close the descriptor step so
            // Display & appearance renders instead of the descriptor wizard.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::View(ViewMessage::Settings(
                        crate::app::view::SettingsMessage::VaultDescriptor(
                            crate::app::view::VaultDescriptorMessage::Start,
                        ),
                    ))),
                ),
            )));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::DisplayAppearance,
                ))),
            );
            let sheet = gui.settings.sheet.as_ref().unwrap();
            let texts = rendered_texts(view(
                sheet,
                gui.preferences_view_model(),
                gui.connect_settings_model(&sheet.origin),
                gui.cube_settings_view(&sheet.origin, sheet),
            ));
            assert!(
                texts.iter().any(|t| t == "Amounts & currency"),
                "Display & appearance must not be shadowed by Vault descriptor: {:?}",
                texts
            );

            // Switch to Backup & protection, reveal the seed phrase, then switch to
            // AI access (which has no SettingsState section message): interrupt() must
            // scrub the revealed recovery phrase from memory.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                // Re-grant AI access after the earlier App::update synced server flags.
                app.cache_mut().ai_access_server_enabled = true;
                app.reviewer_show_seed_phrase_for_test();
                // Ensure Backup & protection renders the revealed words before switching.
                assert!(
                    app.settings_sheet_view(Area::Cube, Section::BackupProtection)
                        .map(rendered_texts)
                        .unwrap_or_default()
                        .iter()
                        .any(|t| t.contains("synthetic")),
                    "fixture should show revealed recovery phrase words"
                );
            }
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::AiAccess,
                ))),
            );
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::AiAccess
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                let backup_texts = app
                    .settings_sheet_view(Area::Cube, Section::BackupProtection)
                    .map(rendered_texts)
                    .unwrap_or_default();
                assert!(
                    !backup_texts.iter().any(|t| t.contains("synthetic")),
                    "switching to AI access must scrub revealed recovery words: {:?}",
                    backup_texts
                );
            }
        });
    }

    #[test]
    fn reconcile_remounts_fallback_section_when_capability_disappears() {
        with_runtime("cdsk65-reconcile-remount", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            app.cache_mut().ai_access_server_enabled = true;
            let (mut gui, pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::AiAccess,
                ))),
            );
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::AiAccess
            );

            // Revoke AI access while on Cube › AI access and reconcile.
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.cache_mut().ai_access_server_enabled = false;
            }
            drop(gui.reconcile_connect_settings());
            let sheet = gui.settings.sheet.as_ref().unwrap();
            assert_eq!(sheet.section, Section::DisplayAppearance);
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert_eq!(
                    app.settings_sheet_menu_for_tests(),
                    Some(&crate::app::menu::Menu::Cube(
                        crate::app::menu::CubeSubMenu::Settings(
                            crate::app::menu::CubeSettingsOption::General
                        )
                    ))
                );
            }
            let texts = rendered_texts(view(
                sheet,
                gui.preferences_view_model(),
                gui.connect_settings_model(&sheet.origin),
                gui.cube_settings_view(&sheet.origin, sheet),
            ));
            assert!(
                texts.iter().any(|t| t == "Amounts & currency"),
                "fallback Display & appearance must be mounted: {:?}",
                texts
            );

            // Now select Vault › Mobile, then drop the mobile key and reconcile.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Mobile,
                ))),
            );
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::Mobile
            );
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.cache_mut().vault_lacks_keychain_key = true;
            }
            drop(gui.reconcile_connect_settings());
            let sheet = gui.settings.sheet.as_ref().unwrap();
            assert_eq!(sheet.section, Section::WalletSigners);
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert_eq!(
                    app.settings_sheet_menu_for_tests(),
                    Some(&crate::app::menu::Menu::Vault(
                        crate::app::menu::VaultSubMenu::Settings(Some(
                            crate::app::menu::SettingsOption::Wallet
                        ))
                    ))
                );
            }
        });
    }

    #[test]
    fn reselecting_current_area_or_section_preserves_in_progress_edits() {
        with_runtime("cdsk65-reselect-preserves-edits", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

            drop(gui.open_settings_sheet(None));
            assert_eq!(gui.settings.sheet.as_ref().unwrap().area, Area::Cube);
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::DisplayAppearance
            );

            // Type an unsaved Cube name edit on Display & appearance.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::View(ViewMessage::Settings(
                        crate::app::view::SettingsMessage::CubeNameEdited(
                            "Draft Cube Name".to_owned(),
                        ),
                    ))),
                ),
            )));

            // Re-clicking the active area toggle or active section must not wipe
            // the in-progress edit.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Cube,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::DisplayAppearance,
                ))),
            );

            let sheet = gui.settings.sheet.as_ref().unwrap();
            let texts = rendered_texts(view(
                sheet,
                gui.preferences_view_model(),
                gui.connect_settings_model(&sheet.origin),
                gui.cube_settings_view(&sheet.origin, sheet),
            ));
            assert!(
                texts
                    .iter()
                    .any(|t| t == "Not saved yet. Press Return to save."),
                "re-clicking current area/section must keep unsaved Cube name edit: {:?}",
                texts
            );
        });
    }

    #[test]
    fn switching_from_display_to_backup_submits_pending_cube_name_once() {
        use iced::futures::StreamExt;
        with_runtime("cdsk65-single-cube-name-submit", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            drop(app.enter_settings_sheet_section(Area::Cube, Section::DisplayAppearance));
            drop(app.update(crate::app::Message::View(ViewMessage::Settings(
                crate::app::view::SettingsMessage::CubeNameEdited("Renamed Cube".to_owned()),
            ))));

            let task = app.enter_settings_sheet_section(Area::Cube, Section::BackupProtection);
            let outputs: Vec<_> = iced::futures::executor::block_on(async {
                match iced_runtime::task::into_stream(task) {
                    Some(stream) => stream.collect::<Vec<_>>().await,
                    None => Vec::new(),
                }
            });
            let submit_count = outputs
                .iter()
                .filter(|action| {
                    matches!(
                        action,
                        iced_runtime::Action::Output(crate::app::Message::View(
                            ViewMessage::Settings(
                                crate::app::view::SettingsMessage::CubeNameSubmitted(name)
                            )
                        )) if name == "Renamed Cube"
                    )
                })
                .count();
            assert_eq!(
                submit_count, 1,
                "expected exactly one CubeNameSubmitted when switching Display -> Backup, got {}",
                submit_count
            );
        });
    }

    fn collect_gui_outputs(task: iced::Task<Message>) -> Vec<Message> {
        use iced::futures::StreamExt;
        iced::futures::executor::block_on(async {
            match iced_runtime::task::into_stream(task) {
                Some(stream) => {
                    stream
                        .filter_map(|action| async move {
                            match action {
                                iced_runtime::Action::Output(msg) => Some(msg),
                                _ => None,
                            }
                        })
                        .collect::<Vec<_>>()
                        .await
                }
                None => Vec::new(),
            }
        })
    }

    fn count_cube_name_submits(
        outputs: &[Message],
        pane_id: iced::widget::pane_grid::Pane,
        tab_id: usize,
        expected: &str,
    ) -> usize {
        outputs
            .iter()
            .filter(|msg| {
                matches!(
                    msg,
                    Message::Pane(p, pane::Message::Tab(t, inner))
                        if *p == pane_id
                            && *t == tab_id
                            && matches!(
                                inner.as_ref(),
                                tab::Message::Run(crate::app::Message::View(ViewMessage::Settings(
                                    crate::app::view::SettingsMessage::CubeNameSubmitted(name)
                                ))) if name == expected
                            )
                )
            })
            .count()
    }

    fn count_spark_nickname_submits(
        outputs: &[Message],
        pane_id: iced::widget::pane_grid::Pane,
        tab_id: usize,
        expected: &str,
    ) -> usize {
        outputs
            .iter()
            .filter(|msg| {
                matches!(
                    msg,
                    Message::Pane(p, pane::Message::Tab(t, inner))
                        if *p == pane_id
                            && *t == tab_id
                            && matches!(
                                inner.as_ref(),
                                tab::Message::Run(crate::app::Message::View(
                                    ViewMessage::SparkSettings(
                                        crate::app::view::SparkSettingsMessage::NicknameSubmitted(
                                            name
                                        )
                                    )
                                )) if name == expected
                            )
                )
            })
            .count()
    }

    #[test]
    fn clear_settings_sheet_flushes_pending_cube_name_on_connect_reopen_and_reconcile() {
        with_runtime("cdsk65-clear-flushes-cube-name", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (second_app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            gui.panes
                .get_mut(pane_id)
                .unwrap()
                .tabs
                .push(tab::Tab::new(tab_id + 1, tab::State::App(second_app)));

            // 1. Jumping to Connect flushes a pending Cube name edit.
            drop(gui.open_settings_sheet_at(None, Some(Area::Cube)));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::View(ViewMessage::Settings(
                        crate::app::view::SettingsMessage::CubeNameEdited(
                            "Before Connect".to_owned(),
                        ),
                    ))),
                ),
            )));
            let jump_outputs = collect_gui_outputs(gui.open_connect_settings(
                ConnectSheetSection::Account,
                None,
                false,
            ));
            assert_eq!(
                count_cube_name_submits(&jump_outputs, pane_id, tab_id, "Before Connect"),
                1,
                "jumping to Connect must flush pending Cube name"
            );

            // 2. Reopening Settings flushes a pending Cube name edit.
            drop(gui.open_settings_sheet_at(None, Some(Area::Cube)));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::View(ViewMessage::Settings(
                        crate::app::view::SettingsMessage::CubeNameEdited(
                            "Before Reopen".to_owned(),
                        ),
                    ))),
                ),
            )));
            let reopen_outputs = collect_gui_outputs(gui.open_settings_sheet(None));
            assert_eq!(
                count_cube_name_submits(&reopen_outputs, pane_id, tab_id, "Before Reopen"),
                1,
                "reopening Settings must flush pending Cube name"
            );

            // 3. Closing via overlay reconciliation (switching tabs) flushes pending Cube name.
            drop(gui.open_settings_sheet_at(None, Some(Area::Cube)));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::View(ViewMessage::Settings(
                        crate::app::view::SettingsMessage::CubeNameEdited(
                            "Before Tab Switch".to_owned(),
                        ),
                    ))),
                ),
            )));
            let reconcile_outputs = collect_gui_outputs(gui.update(Message::Pane(
                pane_id,
                pane::Message::View(pane::ViewMessage::FocusTab(1)),
            )));
            assert!(
                gui.settings.sheet.is_none(),
                "switching tabs must close the Settings sheet via overlay reconciliation"
            );
            assert_eq!(
                count_cube_name_submits(&reconcile_outputs, pane_id, tab_id, "Before Tab Switch"),
                1,
                "overlay reconciliation must flush pending Cube name"
            );
        });
    }

    #[test]
    fn clear_settings_sheet_flushes_pending_spark_nickname_on_connect_reopen_and_reconcile() {
        with_runtime("cdsk65-clear-flushes-spark-nickname", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (second_app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            gui.panes
                .get_mut(pane_id)
                .unwrap()
                .tabs
                .push(tab::Tab::new(tab_id + 1, tab::State::App(second_app)));

            // 1. Jumping to Connect flushes a pending Spark nickname edit.
            drop(gui.open_settings_sheet_at(None, Some(Area::Spark)));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::View(ViewMessage::SparkSettings(
                        crate::app::view::SparkSettingsMessage::NicknameEdited(
                            "Spark Connect".to_owned(),
                        ),
                    ))),
                ),
            )));
            let jump_outputs = collect_gui_outputs(gui.open_connect_settings(
                ConnectSheetSection::Account,
                None,
                false,
            ));
            assert_eq!(
                count_spark_nickname_submits(&jump_outputs, pane_id, tab_id, "Spark Connect"),
                1,
                "jumping to Connect must flush pending Spark nickname"
            );

            // 2. Reopening Settings flushes a pending Spark nickname edit.
            drop(gui.open_settings_sheet_at(None, Some(Area::Spark)));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::View(ViewMessage::SparkSettings(
                        crate::app::view::SparkSettingsMessage::NicknameEdited(
                            "Spark Reopen".to_owned(),
                        ),
                    ))),
                ),
            )));
            let reopen_outputs = collect_gui_outputs(gui.open_settings_sheet(None));
            assert_eq!(
                count_spark_nickname_submits(&reopen_outputs, pane_id, tab_id, "Spark Reopen"),
                1,
                "reopening Settings must flush pending Spark nickname"
            );

            // 3. Closing via overlay reconciliation (switching tabs) flushes pending Spark nickname.
            drop(gui.open_settings_sheet_at(None, Some(Area::Spark)));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::View(ViewMessage::SparkSettings(
                        crate::app::view::SparkSettingsMessage::NicknameEdited(
                            "Spark Tab Switch".to_owned(),
                        ),
                    ))),
                ),
            )));
            let reconcile_outputs = collect_gui_outputs(gui.update(Message::Pane(
                pane_id,
                pane::Message::View(pane::ViewMessage::FocusTab(1)),
            )));
            assert!(
                gui.settings.sheet.is_none(),
                "switching tabs must close the Settings sheet via overlay reconciliation"
            );
            assert_eq!(
                count_spark_nickname_submits(
                    &reconcile_outputs,
                    pane_id,
                    tab_id,
                    "Spark Tab Switch"
                ),
                1,
                "overlay reconciliation must flush pending Spark nickname"
            );
        });
    }
}

#[cfg(test)]
mod deep_link_tests {
    use super::*;
    use crate::app::{
        menu::{CubeSettingsOption, CubeSubMenu, Menu},
        state::connect::account::{
            RecoveryKitReport, RecoveryServiceRow, RecoveryServiceTarget, RecoveryServicesState,
        },
        view::{nav::shell::TOP_BAR_SETTINGS_ID, ConnectAccountMessage, Message as ViewMessage},
        Message as AppMessage,
    };
    use crate::chain::ChainId;
    use crate::dir::CoincubeDirectory;
    use crate::gui::{pane, tab, Config, GlobalCache, Message, ZoomState, GUI};
    use crate::home;

    fn with_runtime(name: &'static str, body: impl FnOnce(&std::path::Path) + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let _guard = rt.enter();
                let path = std::env::temp_dir().join(format!("{}-{}", name, uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&path).unwrap();
                body(&path);
                std::fs::remove_dir_all(&path).ok();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn gui_with_app(
        path: &std::path::Path,
        app: crate::app::App,
    ) -> (GUI, iced::widget::pane_grid::Pane) {
        let pane = pane::Pane::new_with_tab(tab::State::App(app));
        let (panes, pane_id) = iced::widget::pane_grid::State::new(pane);
        let gui = GUI {
            panes,
            focus: Some(pane_id),
            config: Config::new(CoincubeDirectory::new(path.to_path_buf()), None),
            window_id: None,
            window_init: None,
            window_config: None,
            global_cache: GlobalCache::default(),
            theme_mode: Default::default(),
            system_theme: None,
            system_reduces_motion: None,
            settings: Default::default(),
            preferences: super::super::unresolved_test_preferences(),
            zoom: ZoomState::default(),
            worldview_sharing: super::super::worldview::Sharing::default(),
        };
        (gui, pane_id)
    }

    fn backup_menu_message() -> ViewMessage {
        ViewMessage::Menu(Menu::Cube(CubeSubMenu::Settings(
            CubeSettingsOption::Recovery,
        )))
    }

    #[test]
    fn sidebar_backup_row_opens_backup_and_protection() {
        with_runtime("cdsk66-sidebar-backup-row", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

            // Sidebar Backup & protection row emits Menu(Cube(Settings(Recovery))).
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(backup_menu_message())),
                ),
            )));
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("sidebar Backup & protection must open Settings");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
            assert_eq!(
                sheet.origin.focus,
                Some(iced::advanced::widget::Id::new(TOP_BAR_SETTINGS_ID)),
                "deep-linking from the sidebar must return keyboard focus to the Settings button on Close/Esc"
            );
            // The background Cube page stays on Overview (never navigates to legacy Settings).
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert_eq!(
                    app.current_menu_for_test(),
                    &Menu::Cube(CubeSubMenu::Overview)
                );
            }
            drop(gui.close_settings_sheet());

            // An unfocused tab emitting Menu(Recovery) must not hijack the focused tab.
            let (bg_app, _) = crate::app::shell_tests::bitcoin_app(path);
            let bg_tab_id = 99;
            gui.panes
                .get_mut(pane_id)
                .unwrap()
                .tabs
                .push(tab::Tab::new(bg_tab_id, tab::State::App(bg_app)));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    bg_tab_id,
                    tab::Message::Run(AppMessage::View(backup_menu_message())),
                ),
            )));
            assert!(
                gui.settings.sheet.is_none(),
                "background tab recovery deep-link must not open Settings over the active tab"
            );
        });
    }

    #[test]
    fn backup_attention_row_opens_backup_and_protection() {
        with_runtime("cdsk66-backup-attention-row", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            app.cache_mut().current_cube_backed_up = false;
            let (mut gui, pane_id) = gui_with_app(path, app);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

            // The sidebar attention row ("Backup not confirmed · Review") emits
            // Menu(Cube(Settings(Recovery))).
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(backup_menu_message())),
                ),
            )));
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("backup attention row must open Settings");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
        });
    }

    #[test]
    fn open_backup_links_open_backup_and_protection() {
        with_runtime("cdsk66-open-backup-links", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, _pane_id) = gui_with_app(path, app);

            // From Cube › Data & exports: "Open Backup & protection" switches inside Settings.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::DataExports,
                ))),
            );
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::DataExports
            );
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                backup_menu_message(),
            ))));
            let sheet = gui.settings.sheet.as_ref().expect("Settings stays open");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);

            // From Vault › Data & exports: "Open Backup & protection" switches to Cube › Backup & protection.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::VaultDataExports,
                ))),
            );
            assert_eq!(gui.settings.sheet.as_ref().unwrap().area, Area::Vault);
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::VaultDataExports
            );
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                backup_menu_message(),
            ))));
            let sheet = gui.settings.sheet.as_ref().expect("Settings stays open");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
        });
    }

    #[test]
    fn connect_recovery_services_opens_backup_and_protection() {
        with_runtime("cdsk66-connect-recovery-services", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            crate::app::shell_tests::signed_in_connect_for_shell(&mut app);
            app.cache_mut().connect_authenticated = true;
            app.cache_mut().current_cube_server_id = Some(42);
            let target = RecoveryServiceTarget {
                cube_id: 42,
                network: "mainnet".to_owned(),
            };
            let (mut gui, pane_id) = gui_with_app(path, app);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            let generation = gui.panes.get(pane_id).unwrap().tabs[0]
                .app_generation_token()
                .expect("live App generation");

            // 1. Inside an open Cube's Settings › Connect › Recovery services:
            // Must reject when recovery_services are not yet loaded.
            drop(gui.open_connect_settings(ConnectSheetSection::RecoveryServices, None, false));
            assert_eq!(gui.settings.sheet.as_ref().unwrap().area, Area::Connect);
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::RecoveryServices
            );
            drop(gui.update(Message::SettingsSheet(super::Message::Connect(
                ConnectSheetMessage::Account(ConnectAccountMessage::OpenRecoveryService(
                    target.clone(),
                )),
            ))));
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().area,
                Area::Connect,
                "unloaded recovery services must not switch to Cube › Backup & protection"
            );

            // Populate authoritative RecoveryServicesState::Ready rows.
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.connect_sheet_account_mut().recovery_services =
                    RecoveryServicesState::Ready(vec![RecoveryServiceRow {
                        target: target.clone(),
                        name: "This Cube".to_owned(),
                        kit: RecoveryKitReport::Reported,
                    }]);
            }

            // Must reject a different Cube ID / network even when Ready.
            drop(gui.update(Message::SettingsSheet(super::Message::Connect(
                ConnectSheetMessage::Account(ConnectAccountMessage::OpenRecoveryService(
                    RecoveryServiceTarget {
                        cube_id: 99,
                        network: "mainnet".to_owned(),
                    },
                )),
            ))));
            assert_eq!(gui.settings.sheet.as_ref().unwrap().area, Area::Connect);

            // Must reject when on another Connect section (e.g. Plan & billing).
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::PlanBilling,
                ))),
            );
            drop(gui.update(Message::SettingsSheet(super::Message::Connect(
                ConnectSheetMessage::Account(ConnectAccountMessage::OpenRecoveryService(
                    target.clone(),
                )),
            ))));
            assert_eq!(gui.settings.sheet.as_ref().unwrap().area, Area::Connect);
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::PlanBilling
            );

            // Return to Recovery services and deliver the Ready recovery_services snapshot
            // (selecting Recovery services triggers reload_overview() which moves state to Loading).
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::RecoveryServices,
                ))),
            );
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.connect_sheet_account_mut().recovery_services =
                    RecoveryServicesState::Ready(vec![RecoveryServiceRow {
                        target: target.clone(),
                        name: "This Cube".to_owned(),
                        kit: RecoveryKitReport::Reported,
                    }]);
            }
            drop(gui.update(Message::SettingsSheet(super::Message::Connect(
                ConnectSheetMessage::Account(ConnectAccountMessage::OpenRecoveryService(target)),
            ))));
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Connect › Recovery services switches to Cube › Backup & protection");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
            drop(gui.close_settings_sheet());

            // 2. Launcher RunToRecovery / unlock handoff arrives as AppAsync(gen, Menu(Recovery))
            // and opens Settings › Cube › Backup & protection, while a stale generation is ignored.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::AppAsync(
                        generation + 1,
                        Box::new(tab::Message::Run(AppMessage::View(backup_menu_message()))),
                    ),
                ),
            )));
            assert!(
                gui.settings.sheet.is_none(),
                "stale generation recovery handoff must be ignored"
            );

            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::AppAsync(
                        generation,
                        Box::new(tab::Message::Run(AppMessage::View(backup_menu_message()))),
                    ),
                ),
            )));
            let sheet =
                gui.settings.sheet.as_ref().expect(
                    "RunToRecovery handoff must open Settings › Cube › Backup & protection",
                );
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
            assert_eq!(
                sheet.origin.focus,
                Some(iced::advanced::widget::Id::new(TOP_BAR_SETTINGS_ID))
            );
        });
    }

    #[test]
    fn launcher_recovery_services_invalidation_and_remote_close() {
        let _guard = crate::app::session::test_guard();
        with_runtime("cdsk66-launcher-recovery-services", |path| {
            let root = CoincubeDirectory::new(path.to_path_buf());
            let mut gui = super::this_device_tests::launcher_gui(&root);
            let pane_id = gui.focus.unwrap();
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            // Settle Home's initial datadir probe so the Launcher catalog
            // (not the `State::Unchecked` startup loader) is mounted.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(home::Message::Checked {
                        for_chain: ChainId::Bitcoin,
                        res: Ok(home::State::NoCube { create_cube: false }),
                    }),
                ),
            )));
            let target = RecoveryServiceTarget {
                cube_id: 193,
                network: "mainnet".to_owned(),
            };

            let session_gen = {
                let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state
                else {
                    unreachable!()
                };
                let mut client = crate::services::coincube::CoincubeClient::new();
                client.set_token("synthetic-recovery-token");
                home.connect_account.install_admitted_client(client);
                home.connect_account.user = Some(crate::services::coincube::User {
                    id: 7,
                    email: "recovery@example.invalid".into(),
                    email_verified: Some(true),
                    display_name: None,
                });
                home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Dashboard;
                home.connect_account.recovery_services =
                    RecoveryServicesState::Ready(vec![RecoveryServiceRow {
                        target: target.clone(),
                        name: "Remote Bitcoin".to_owned(),
                        kit: RecoveryKitReport::Reported,
                    }]);
                home.connect_account.session_generation()
            };

            // Open Settings › Connect › Recovery services on Launcher, then deliver the Ready rows.
            drop(gui.open_connect_settings(ConnectSheetSection::RecoveryServices, None, false));
            {
                let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state
                else {
                    unreachable!()
                };
                assert!(
                    home.settings_recovery_services_open,
                    "opening Settings › Connect › Recovery services must arm Launcher resolution"
                );
                home.connect_account.recovery_services =
                    RecoveryServicesState::Ready(vec![RecoveryServiceRow {
                        target: target.clone(),
                        name: "Remote Bitcoin".to_owned(),
                        kit: RecoveryKitReport::Reported,
                    }]);
            }

            // Clicking a row increments recovery_open_request.
            drop(gui.update(Message::SettingsSheet(super::Message::Connect(
                ConnectSheetMessage::Account(ConnectAccountMessage::OpenRecoveryService(
                    target.clone(),
                )),
            ))));
            let stale_request = {
                let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                    unreachable!()
                };
                home.recovery_open_request_for_test()
            };
            assert!(stale_request > 0);

            // Leaving Recovery services invalidates the pending request.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Account,
                ))),
            );
            {
                let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                    unreachable!()
                };
                assert!(!home.settings_recovery_services_open);
                assert_ne!(home.recovery_open_request_for_test(), stale_request);
            }

            // Return to Recovery services, deliver Ready rows, and resolve a Remote Bitcoin cube:
            // Launcher opens the Cubes catalog and closes Settings.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::RecoveryServices,
                ))),
            );
            if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                home.connect_account.recovery_services =
                    RecoveryServicesState::Ready(vec![RecoveryServiceRow {
                        target: target.clone(),
                        name: "Remote Bitcoin".to_owned(),
                        kit: RecoveryKitReport::Reported,
                    }]);
            }
            drop(gui.update(Message::SettingsSheet(super::Message::Connect(
                ConnectSheetMessage::Account(ConnectAccountMessage::OpenRecoveryService(
                    target.clone(),
                )),
            ))));
            let active_request = {
                let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                    unreachable!()
                };
                home.recovery_open_request_for_test()
            };

            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(home::Message::RecoveryServiceResolved {
                        target,
                        session_generation: session_gen,
                        user_id: 7,
                        request: active_request,
                        result: Ok(home::RecoveryServiceDestination::remote_for_test(
                            ChainId::Bitcoin,
                            193,
                            "remote-bitcoin",
                        )),
                    }),
                ),
            )));
            assert!(
                gui.settings.sheet.is_none(),
                "resolving a Remote recovery cube from Settings must close Settings so the Cubes catalog is visible"
            );
            let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                unreachable!()
            };
            assert!(
                home.catalog_visible_for_test(),
                "Home must leave State::Unchecked / Create journey and show the Launcher catalog"
            );
            assert!(
                home.catalog_floor_contains_cube_for_test(ChainId::Bitcoin, "remote-bitcoin"),
                "resolving a Remote recovery cube must reveal it on the visible Launcher catalog"
            );
            assert!(!home.showing_create_journey());
            assert!(!home.settings_recovery_services_open);
        });
    }

    #[test]
    fn settings_recovery_leave_does_not_cancel_overview_open_but_cancels_settings_open() {
        let _guard = crate::app::session::test_guard();
        with_runtime("cdsk66-overview-vs-settings-recovery", |path| {
            let root = CoincubeDirectory::new(path.to_path_buf());
            let mut gui = super::this_device_tests::launcher_gui(&root);
            let pane_id = gui.focus.unwrap();
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            // Settle Home's initial datadir probe so the Launcher catalog
            // (not the `State::Unchecked` startup loader) is mounted.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(home::Message::Checked {
                        for_chain: ChainId::Bitcoin,
                        res: Ok(home::State::NoCube { create_cube: false }),
                    }),
                ),
            )));
            let target = RecoveryServiceTarget {
                cube_id: 193,
                network: "mainnet".to_owned(),
            };
            let ready_rows = || {
                RecoveryServicesState::Ready(vec![RecoveryServiceRow {
                    target: target.clone(),
                    name: "Remote Bitcoin".to_owned(),
                    kit: RecoveryKitReport::Reported,
                }])
            };

            let session_gen = {
                let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state
                else {
                    unreachable!()
                };
                let mut client = crate::services::coincube::CoincubeClient::new();
                client.set_token("synthetic-recovery-token");
                home.connect_account.install_admitted_client(client);
                home.connect_account.user = Some(crate::services::coincube::User {
                    id: 7,
                    email: "recovery@example.invalid".into(),
                    email_verified: Some(true),
                    display_name: None,
                });
                home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Dashboard;
                home.connect_account.active_sub = crate::app::menu::ConnectSubMenu::Overview;
                home.connect_account.recovery_services = ready_rows();
                home.connect_account.session_generation()
            };

            // 1. Start a recovery open from Launcher Connect Overview.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(home::Message::View(home::ViewMessage::ConnectAccount(
                        ConnectAccountMessage::OpenRecoveryService(target.clone()),
                    ))),
                ),
            )));
            let overview_request = {
                let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                    unreachable!()
                };
                home.recovery_open_request_for_test()
            };
            assert!(overview_request > 0);

            // Open Settings › Connect › Recovery services, switch to Account, return,
            // and close Settings (Close/Esc). None of these may cancel the Overview open.
            drop(gui.open_connect_settings(ConnectSheetSection::RecoveryServices, None, false));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Account,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::RecoveryServices,
                ))),
            );
            drop(gui.update(Message::SettingsSheet(super::Message::Close)));
            assert!(gui.settings.sheet.is_none());

            if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                assert!(!home.settings_recovery_services_open);
                assert_eq!(
                    home.recovery_open_request_for_test(),
                    overview_request,
                    "leaving Settings › Connect › Recovery services must not invalidate an Overview recovery open"
                );
                home.connect_account.recovery_services = ready_rows();
            }

            // The in-flight Overview open still resolves and navigates to the Cubes catalog.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(home::Message::RecoveryServiceResolved {
                        target: target.clone(),
                        session_generation: session_gen,
                        user_id: 7,
                        request: overview_request,
                        result: Ok(home::RecoveryServiceDestination::remote_for_test(
                            ChainId::Bitcoin,
                            193,
                            "remote-bitcoin",
                        )),
                    }),
                ),
            )));
            {
                let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state
                else {
                    unreachable!()
                };
                assert_ne!(home.recovery_open_request_for_test(), overview_request);
                assert!(!home.showing_create_journey());
                // Return Launcher to Overview for part 2.
                home.connect_account.active_sub = crate::app::menu::ConnectSubMenu::Overview;
                home.connect_account.recovery_services = ready_rows();
            }

            // 2. Start a recovery open from Settings › Connect › Recovery services while
            // Overview is active underneath; closing Settings must invalidate it.
            drop(gui.open_connect_settings(ConnectSheetSection::RecoveryServices, None, false));
            if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                home.connect_account.recovery_services = ready_rows();
            }
            drop(gui.update(Message::SettingsSheet(super::Message::Connect(
                ConnectSheetMessage::Account(ConnectAccountMessage::OpenRecoveryService(
                    target.clone(),
                )),
            ))));
            let settings_request = {
                let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                    unreachable!()
                };
                home.recovery_open_request_for_test()
            };
            assert!(settings_request > overview_request);

            drop(gui.update(Message::SettingsSheet(super::Message::Close)));
            assert!(gui.settings.sheet.is_none());
            let invalidated_request = {
                let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state
                else {
                    unreachable!()
                };
                assert_ne!(
                    home.recovery_open_request_for_test(),
                    settings_request,
                    "closing Settings › Connect › Recovery services must invalidate a Settings-originated recovery open even when Overview is active underneath"
                );
                home.connect_account.recovery_services = ready_rows();
                home.recovery_open_request_for_test()
            };

            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(home::Message::RecoveryServiceResolved {
                        target,
                        session_generation: session_gen,
                        user_id: 7,
                        request: settings_request,
                        result: Ok(home::RecoveryServiceDestination::remote_for_test(
                            ChainId::Bitcoin,
                            193,
                            "remote-bitcoin",
                        )),
                    }),
                ),
            )));
            let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                unreachable!()
            };
            assert_eq!(
                home.recovery_open_request_for_test(),
                invalidated_request,
                "invalidated Settings-originated recovery open must not resolve on Overview"
            );
        });
    }
}

#[cfg(test)]
mod inline_confirm_tests {
    use super::*;
    use crate::app::{
        local_mcp,
        local_switch::RunningScan,
        view::{
            Message as ViewMessage, NodeSettingsMessage, SettingsMessage, SparkSettingsMessage,
        },
    };
    use crate::dir::CoincubeDirectory;
    use crate::gui::{pane, tab, Config, GlobalCache, Message, ZoomState, GUI};
    use crate::node::bitcoind::NodeFlavor;

    fn with_runtime(name: &'static str, body: impl FnOnce(&std::path::Path) + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let _guard = rt.enter();
                let path = std::env::temp_dir().join(format!("{}-{}", name, uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&path).unwrap();
                body(&path);
                std::fs::remove_dir_all(&path).ok();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn gui_with_app(
        path: &std::path::Path,
        app: crate::app::App,
    ) -> (GUI, iced::widget::pane_grid::Pane) {
        let pane = pane::Pane::new_with_tab(tab::State::App(app));
        let (panes, pane_id) = iced::widget::pane_grid::State::new(pane);
        let gui = GUI {
            panes,
            focus: Some(pane_id),
            config: Config::new(CoincubeDirectory::new(path.to_path_buf()), None),
            window_id: None,
            window_init: None,
            window_config: None,
            global_cache: GlobalCache::default(),
            theme_mode: Default::default(),
            system_theme: None,
            system_reduces_motion: None,
            settings: Default::default(),
            preferences: super::super::unresolved_test_preferences(),
            zoom: ZoomState::default(),
            worldview_sharing: super::super::worldview::Sharing::default(),
        };
        (gui, pane_id)
    }

    fn rendered_texts<'a, M>(mut element: Element<'a, M>) -> Vec<String> {
        use iced::advanced::widget::operation::Operation;
        use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
        let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        ))
        .expect("software renderer");
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1440.0, 900.0)),
        );
        #[derive(Default)]
        struct CollectText(Vec<String>);
        impl Operation for CollectText {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _id: Option<&Id>, _bounds: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }
        }
        let mut texts = CollectText::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut texts);
        texts.0
    }

    fn press_escape(gui: &mut GUI) {
        drop(gui.update(Message::KeyPressed(crate::gui::Key::Escape)));
    }

    fn send_settings_app(gui: &mut GUI, view_msg: ViewMessage) {
        use iced::futures::StreamExt;
        let task = gui.update(Message::SettingsSheet(super::Message::App(view_msg)));
        let actions: Vec<_> = iced::futures::executor::block_on(async {
            match iced_runtime::task::into_stream(task) {
                Some(stream) => stream.collect::<Vec<_>>().await,
                None => Vec::new(),
            }
        });
        for action in actions {
            if let iced_runtime::Action::Output(msg) = action {
                drop(gui.update(msg));
            }
        }
    }

    #[test]
    fn node_flavor_switch_confirm_renders_inline() {
        with_runtime("cdsk67-node-flavor-inline", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Node,
                ))),
            );

            // Set managed bitcoind + pending flavor switch on the mounted BitcoindSettingsState.
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                let node = app
                    .vault_settings_mut_for_tests()
                    .and_then(|v| v.bitcoind_mut_for_tests())
                    .expect("Vault › Node mounts BitcoindSettingsState");
                node.enable_managed_bitcoind_for_tests(NodeFlavor::Core);
                node.set_pending_flavor_switch_for_tests(Some(NodeFlavor::Knots));
                assert!(matches!(
                    app.settings_sheet_escape_intent(Area::Vault, Section::Node),
                    Some(ViewMessage::Settings(SettingsMessage::NodeSettings(
                        NodeSettingsMessage::CancelFlavorSwitch
                    )))
                ));
            }

            let texts = rendered_texts(gui.view());
            assert!(
                texts
                    .iter()
                    .any(|t| t == "Switch node software to Bitcoin Knots?"),
                "flavor switch confirm must render inline inside Settings › Vault › Node: {:?}",
                texts
            );
            assert!(
                texts.iter().any(|t| t == "Cancel") && texts.iter().any(|t| t == "Switch"),
                "inline flavor switch confirm must expose Cancel and Switch buttons: {:?}",
                texts
            );

            // Collapsing "Advanced node settings" clears the pending flavor switch.
            send_settings_app(
                &mut gui,
                ViewMessage::Settings(SettingsMessage::NodeSettings(
                    NodeSettingsMessage::NodeAdvancedToggled,
                )),
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(
                    app.settings_sheet_escape_intent(Area::Vault, Section::Node)
                        .is_none(),
                    "collapsing Advanced node settings must clear pending flavor switch"
                );
            }
            let after_collapse = rendered_texts(gui.view());
            assert!(
                !after_collapse
                    .iter()
                    .any(|t| t == "Switch node software to Bitcoin Knots?"),
                "collapsed Advanced section must not render the flavor switch confirm"
            );

            // Re-arm and verify leaving Vault › Node also interrupts it.
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.vault_settings_mut_for_tests()
                    .and_then(|v| v.bitcoind_mut_for_tests())
                    .unwrap()
                    .set_pending_flavor_switch_for_tests(Some(NodeFlavor::Knots));
            }
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::VaultDataExports,
                ))),
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app
                    .settings_sheet_escape_intent(Area::Vault, Section::Node)
                    .is_none());
            }
        });
    }

    #[test]
    fn node_scan_discard_confirm_renders_inline() {
        with_runtime("cdsk67-node-scan-discard-inline", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Node,
                ))),
            );

            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                let node = app
                    .vault_settings_mut_for_tests()
                    .and_then(|v| v.bitcoind_mut_for_tests())
                    .expect("Vault › Node mounts BitcoindSettingsState");
                node.set_pending_scan_discard_for_tests(Some(RunningScan::WalletSync));
            }

            let texts = rendered_texts(gui.view());
            assert!(
                texts.iter().any(|t| t == "Your Vault is still scanning"),
                "scan discard confirm must render inline inside Settings › Vault › Node"
            );
            assert!(
                texts.iter().any(|t| t == "Keep scanning")
                    && texts.iter().any(|t| t == "Switch anyway"),
                "inline scan discard confirm must expose both actions"
            );
        });
    }

    #[test]
    fn spark_auto_convert_off_confirm_renders_inline_under_row() {
        with_runtime("cdsk67-spark-auto-convert-inline", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Spark,
                ))),
            );
            send_settings_app(
                &mut gui,
                ViewMessage::SparkSettings(SparkSettingsMessage::BridgeReachable {
                    recoverable_funds_sats: 0,
                }),
            );
            send_settings_app(
                &mut gui,
                ViewMessage::SparkSettings(SparkSettingsMessage::UserSettingsLoaded(
                    coincube_spark_protocol::GetUserSettingsOk {
                        private_mode_enabled: false,
                        stable_balance_active: true,
                    },
                )),
            );
            send_settings_app(
                &mut gui,
                ViewMessage::SparkSettings(SparkSettingsMessage::AutoConvertOffRequested),
            );

            let texts = rendered_texts(gui.view());
            let auto_idx = texts
                .iter()
                .position(|t| t == "Auto-convert received bitcoin")
                .expect("Auto-convert row");
            let confirm_idx = texts
                .iter()
                .position(|t| t == "Turn off auto-convert?")
                .expect("inline auto-convert off confirm");
            let pay_from_idx = texts
                .iter()
                .position(|t| t == "Pay from USDB when bitcoin runs short")
                .expect("Pay from USDB row");
            assert!(
                auto_idx < confirm_idx && confirm_idx < pay_from_idx,
                "Spark confirm must sit directly under Auto-convert received bitcoin"
            );

            // Leaving Balances & conversion clears confirm_off.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::SparkConnections,
                ))),
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(!app.spark_settings_for_tests().confirm_off_for_tests());
            }
        });
    }

    #[test]
    fn ai_access_revoke_confirm_renders_inline_under_client_row() {
        let _ai_access = crate::feature_flags::test_override::ai_access(true);
        with_runtime("cdsk67-ai-access-revoke-inline", |path| {
            std::fs::create_dir_all(path.join("bitcoin")).unwrap();
            let (mut app, wallet) = crate::app::shell_tests::bitcoin_app(path);
            let cube_id = app.cube_settings().id.clone();
            let client_id = app.local_mcp_mut_for_tests().seed_client_for_tests(
                path,
                &wallet,
                &cube_id,
                "Inline client",
            );
            app.cache_mut().ai_access_server_enabled = true;

            let (mut gui, pane_id) = gui_with_app(path, app);
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::AiAccess,
                ))),
            );
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.cache_mut().ai_access_server_enabled = true;
            }
            send_settings_app(
                &mut gui,
                ViewMessage::LocalMcp(local_mcp::Message::RequestRevokePair(client_id.clone())),
            );

            let texts = rendered_texts(gui.view());
            let client_idx = texts
                .iter()
                .position(|t| t == "Inline client")
                .expect("paired client row");
            let confirm_idx = texts
                .iter()
                .position(|t| t == "Revoke this client's access?")
                .expect("inline revoke confirm");
            assert!(
                confirm_idx > client_idx,
                "AI access revoke confirm must render inline under its paired client row"
            );

            // Clicking "Close" on the managed client row closes both the row and pending revoke.
            send_settings_app(
                &mut gui,
                ViewMessage::LocalMcp(local_mcp::Message::ManageClient(client_id.clone())),
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(
                    app.settings_sheet_escape_intent(Area::Cube, Section::AiAccess)
                        .is_none(),
                    "closing the client row must clear the inline revoke confirm"
                );
            }
            let texts_after_close = rendered_texts(gui.view());
            assert!(
                !texts_after_close
                    .iter()
                    .any(|t| t == "Revoke this client's access?"),
                "revoke confirm must disappear after clicking Close"
            );

            // Re-open revoke confirm, then press Escape: closes confirm first, Settings second.
            send_settings_app(
                &mut gui,
                ViewMessage::LocalMcp(local_mcp::Message::RequestRevokePair(client_id.clone())),
            );
            press_escape(&mut gui);
            assert!(
                gui.settings.sheet.is_some(),
                "first Escape in AI access must close the inline revoke confirm without closing Settings"
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app
                    .settings_sheet_escape_intent(Area::Cube, Section::AiAccess)
                    .is_none());
            }

            // Re-open and verify leaving AI access clears pending revoke.
            send_settings_app(
                &mut gui,
                ViewMessage::LocalMcp(local_mcp::Message::RequestRevokePair(client_id)),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::DisplayAppearance,
                ))),
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app
                    .settings_sheet_escape_intent(Area::Cube, Section::AiAccess)
                    .is_none());
            }
        });
    }

    #[test]
    fn escape_closes_an_open_confirm_before_settings() {
        with_runtime("cdsk67-escape-confirm-before-settings", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);

            // 1. Spark auto-convert off confirm: first Esc closes confirm, second closes Settings.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Spark,
                ))),
            );
            send_settings_app(
                &mut gui,
                ViewMessage::SparkSettings(SparkSettingsMessage::UserSettingsLoaded(
                    coincube_spark_protocol::GetUserSettingsOk {
                        private_mode_enabled: false,
                        stable_balance_active: true,
                    },
                )),
            );
            send_settings_app(
                &mut gui,
                ViewMessage::SparkSettings(SparkSettingsMessage::AutoConvertOffRequested),
            );

            press_escape(&mut gui);
            assert!(
                gui.settings.sheet.is_some(),
                "first Escape must close the open confirm without closing Settings"
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(!app.spark_settings_for_tests().confirm_off_for_tests());
            }
            press_escape(&mut gui);
            assert!(
                gui.settings.sheet.is_none(),
                "second Escape must close Settings once no confirm is open"
            );

            // 2. Vault › Node scan-discard confirm: first Esc closes confirm, second closes Settings.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Node,
                ))),
            );
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.vault_settings_mut_for_tests()
                    .and_then(|v| v.bitcoind_mut_for_tests())
                    .unwrap()
                    .set_pending_scan_discard_for_tests(Some(RunningScan::Rescan));
            }
            press_escape(&mut gui);
            assert!(gui.settings.sheet.is_some());
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app
                    .settings_sheet_escape_intent(Area::Vault, Section::Node)
                    .is_none());
            }
            press_escape(&mut gui);
            assert!(gui.settings.sheet.is_none());

            // 3. Cube › Payment checks off confirm: first Esc closes confirm, second closes Settings.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Cube,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::PaymentChecks,
                ))),
            );
            send_settings_app(
                &mut gui,
                ViewMessage::Settings(SettingsMessage::AskRecipientChecksOff),
            );
            press_escape(&mut gui);
            assert!(gui.settings.sheet.is_some());
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app
                    .settings_sheet_escape_intent(Area::Cube, Section::PaymentChecks)
                    .is_none());
            }
            press_escape(&mut gui);
            assert!(gui.settings.sheet.is_none());

            // 4. Vault › Mobile pending remove phone: first Esc cancels, second closes Settings.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Mobile,
                ))),
            );
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.vault_settings_mut_for_tests()
                    .and_then(|v| v.local_signing_mut_for_tests())
                    .expect("Vault › Mobile mounts LocalSigningState")
                    .pending_remove_phone = Some("deadbeef".to_owned());
            }
            press_escape(&mut gui);
            assert!(
                gui.settings.sheet.is_some(),
                "first Escape in Vault › Mobile must close the remove-phone confirm"
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app
                    .settings_sheet_escape_intent(Area::Vault, Section::Mobile)
                    .is_none());
            }
            press_escape(&mut gui);
            assert!(gui.settings.sheet.is_none());

            // 5. Stale/unfocused origin: Escape clears the stale sheet without dispatching
            // into the unfocused tab's confirm state.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::Node,
                ))),
            );
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.vault_settings_mut_for_tests()
                    .and_then(|v| v.bitcoind_mut_for_tests())
                    .unwrap()
                    .set_pending_scan_discard_for_tests(Some(RunningScan::Rescan));
            }
            let (other_app, _) = crate::app::shell_tests::bitcoin_app(path);
            let pane = gui.panes.get_mut(pane_id).unwrap();
            pane.tabs
                .push(tab::Tab::new(99, tab::State::App(other_app)));
            pane.focused_tab = 1;
            press_escape(&mut gui);
            assert!(
                gui.settings.sheet.is_none(),
                "stale Settings sheet on an unfocused tab must be cleared on Escape"
            );
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(
                    app.settings_sheet_menu_for_tests().is_none(),
                    "clearing the stale sheet must leave the unfocused tab's settings sheet cleanly"
                );
                assert!(
                    app.settings_sheet_escape_intent(Area::Vault, Section::Node)
                        .is_none(),
                    "leaving the stale sheet must interrupt the unfocused tab's pending confirm"
                );
            }
        });
    }

    #[test]
    fn escape_cancels_inline_confirms_on_full_page_settings_routes_when_sheet_closed() {
        use crate::app::menu::{
            CubeSettingsOption, CubeSubMenu, Menu, SettingsOption, SparkSettingsOption,
            SparkSubMenu, VaultSubMenu,
        };
        use crate::app::Message as AppMessage;
        with_runtime("cdsk67-full-page-escape", |path| {
            let _ai_access = crate::feature_flags::test_override::ai_access(true);
            std::fs::create_dir_all(path.join("bitcoin")).unwrap();
            let (mut app, wallet) = crate::app::shell_tests::bitcoin_app(path);
            let cube_id = app.cube_settings().id.clone();
            let paired_id = app.local_mcp_mut_for_tests().seed_client_for_tests(
                path,
                &wallet,
                &cube_id,
                "Full-page client",
            );
            app.cache_mut().ai_access_server_enabled = true;
            let (mut gui, pane_id) = gui_with_app(path, app);
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            assert!(gui.settings.sheet.is_none());

            // 1. Vault › Node full page: Escape cancels pending scan discard, then flavor switch,
            // with innermost shell disclosure taking precedence first.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(ViewMessage::Menu(Menu::Vault(
                        VaultSubMenu::Settings(Some(SettingsOption::Node)),
                    )))),
                ),
            )));
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                let node = app
                    .vault_settings_mut_for_tests()
                    .and_then(|v| v.bitcoind_mut_for_tests())
                    .expect("Vault › Node mounts BitcoindSettingsState");
                node.enable_managed_bitcoind_for_tests(NodeFlavor::Core);
                node.set_pending_scan_discard_for_tests(Some(RunningScan::WalletSync));
                node.set_pending_flavor_switch_for_tests(Some(NodeFlavor::Knots));
                assert!(matches!(
                    app.shell_escape_intent(),
                    Some(ViewMessage::Settings(SettingsMessage::NodeSettings(
                        NodeSettingsMessage::CancelSwitchDiscardingScan
                    )))
                ));
                // Innermost shell disclosure takes precedence over the page confirm.
                app.cache_mut().cube_switcher_open = true;
                assert!(matches!(
                    app.shell_escape_intent(),
                    Some(ViewMessage::ToggleCubeSwitcher)
                ));
            }
            press_escape(&mut gui);
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(!app.cache().cube_switcher_open);
                assert!(matches!(
                    app.shell_escape_intent(),
                    Some(ViewMessage::Settings(SettingsMessage::NodeSettings(
                        NodeSettingsMessage::CancelSwitchDiscardingScan
                    )))
                ));
            }
            press_escape(&mut gui);
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(matches!(
                    app.shell_escape_intent(),
                    Some(ViewMessage::Settings(SettingsMessage::NodeSettings(
                        NodeSettingsMessage::CancelFlavorSwitch
                    )))
                ));
            }
            press_escape(&mut gui);
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app.shell_escape_intent().is_none());
            }

            // 2. Spark › Balances & conversion full page (both `Some(General)` and `None`):
            // Escape cancels "Turn off auto-convert?".
            for route in [
                Menu::Spark(SparkSubMenu::Settings(Some(SparkSettingsOption::General))),
                Menu::Spark(SparkSubMenu::Settings(None)),
            ] {
                drop(gui.update(Message::Pane(
                    pane_id,
                    pane::Message::tab(
                        tab_id,
                        tab::Message::Run(AppMessage::View(ViewMessage::Menu(route))),
                    ),
                )));
                for msg in [
                    ViewMessage::SparkSettings(SparkSettingsMessage::BridgeReachable {
                        recoverable_funds_sats: 0,
                    }),
                    ViewMessage::SparkSettings(SparkSettingsMessage::UserSettingsLoaded(
                        coincube_spark_protocol::GetUserSettingsOk {
                            private_mode_enabled: false,
                            stable_balance_active: true,
                        },
                    )),
                    ViewMessage::SparkSettings(SparkSettingsMessage::AutoConvertOffRequested),
                ] {
                    drop(gui.update(Message::Pane(
                        pane_id,
                        pane::Message::tab(tab_id, tab::Message::Run(AppMessage::View(msg))),
                    )));
                }
                if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                    assert!(app.spark_settings_for_tests().confirm_off_for_tests());
                    assert!(matches!(
                        app.shell_escape_intent(),
                        Some(ViewMessage::SparkSettings(
                            SparkSettingsMessage::AutoConvertOffCancelled
                        ))
                    ));
                }
                press_escape(&mut gui);
                if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                    assert!(!app.spark_settings_for_tests().confirm_off_for_tests());
                    assert!(app.shell_escape_intent().is_none());
                }
            }

            // 3. Cube › AI access full page: Escape cancels pending revoke and leaves other
            // routes untouched when not on AI access.
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.cache_mut().ai_access_server_enabled = true;
            }
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(ViewMessage::Menu(Menu::Cube(
                        CubeSubMenu::Settings(CubeSettingsOption::AiAccess),
                    )))),
                ),
            )));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(ViewMessage::LocalMcp(
                        local_mcp::Message::RequestRevokePair(paired_id.clone()),
                    ))),
                ),
            )));
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(matches!(
                    app.shell_escape_intent(),
                    Some(ViewMessage::LocalMcp(local_mcp::Message::CancelRevokePair))
                ));
            }
            press_escape(&mut gui);
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app.shell_escape_intent().is_none());
            }

            // On a non-settings route (Overview), Escape must not cancel a stale confirm.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(ViewMessage::LocalMcp(
                        local_mcp::Message::RequestRevokePair(paired_id),
                    ))),
                ),
            )));
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(ViewMessage::Menu(Menu::Cube(
                        CubeSubMenu::Overview,
                    )))),
                ),
            )));
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert!(app.shell_escape_intent().is_none());
            }
        });
    }
}

#[cfg(test)]
mod own_screen_flow_tests {
    use super::*;
    use crate::app::{
        menu::{CubeSubMenu, Menu},
        state::settings::{general::BackupSeedState, recovery_kit::RecoveryKitState},
        view::{
            BackupWalletMessage, ConnectAccountMessage, Message as ViewMessage, RecoveryKitMessage,
            RecoveryKitMode, SettingsMessage, VaultDescriptorMessage,
        },
        Message as AppMessage,
    };
    use crate::dir::CoincubeDirectory;
    use crate::export::ImportExportMessage;
    use crate::gui::{pane, tab, Config, GlobalCache, Message, ZoomState, GUI};
    use crate::services::coincube::{
        BillingCycle, ConnectPlan, PlanEntitlements, PlanStatus, PlanTier, RecoveryKitStatus,
    };

    fn with_runtime(name: &'static str, body: impl FnOnce(&std::path::Path) + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(16 * 1024 * 1024)
            .spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let _guard = rt.enter();
                let path = std::env::temp_dir().join(format!("{}-{}", name, uuid::Uuid::new_v4()));
                std::fs::create_dir_all(&path).unwrap();
                body(&path);
                std::fs::remove_dir_all(&path).ok();
            })
            .unwrap()
            .join()
            .unwrap();
    }

    fn gui_with_app(
        path: &std::path::Path,
        app: crate::app::App,
    ) -> (GUI, iced::widget::pane_grid::Pane) {
        let pane = pane::Pane::new_with_tab(tab::State::App(app));
        let (panes, pane_id) = iced::widget::pane_grid::State::new(pane);
        let gui = GUI {
            panes,
            focus: Some(pane_id),
            config: Config::new(CoincubeDirectory::new(path.to_path_buf()), None),
            window_id: None,
            window_init: None,
            window_config: None,
            global_cache: GlobalCache::default(),
            theme_mode: Default::default(),
            system_theme: None,
            system_reduces_motion: None,
            settings: Default::default(),
            preferences: super::super::unresolved_test_preferences(),
            zoom: ZoomState::default(),
            worldview_sharing: super::super::worldview::Sharing::default(),
        };
        (gui, pane_id)
    }

    fn rendered_texts<'a, M>(mut element: Element<'a, M>) -> Vec<String> {
        use iced::advanced::widget::operation::Operation;
        use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
        let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        ))
        .expect("software renderer");
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1440.0, 900.0)),
        );
        #[derive(Default)]
        struct CollectText(Vec<String>);
        impl Operation for CollectText {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _id: Option<&Id>, _bounds: iced::Rectangle, text: &str) {
                self.0.push(text.to_owned());
            }
        }
        let mut texts = CollectText::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut texts);
        texts.0
    }

    fn press_escape(gui: &mut GUI) {
        drop(gui.update(Message::KeyPressed(crate::gui::Key::Escape)));
    }

    fn send_app_view(gui: &mut GUI, pane_id: iced::widget::pane_grid::Pane, view_msg: ViewMessage) {
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(tab_id, tab::Message::Run(AppMessage::View(view_msg))),
        )));
    }

    fn drain_task_into_gui(gui: &mut GUI, task: iced::Task<Message>) {
        use iced::futures::StreamExt;
        let actions: Vec<_> = iced::futures::executor::block_on(async {
            match iced_runtime::task::into_stream(task) {
                Some(stream) => stream.collect::<Vec<_>>().await,
                None => Vec::new(),
            }
        });
        for action in actions {
            if let iced_runtime::Action::Output(msg) = action {
                drop(gui.update(msg));
            }
        }
    }

    fn signed_in_connect_account(acct: &mut ConnectAccountPanel) {
        let mut client = crate::services::coincube::CoincubeClient::new();
        client.set_token("synthetic-plan-token");
        acct.install_admitted_client(client);
        acct.user = Some(crate::services::coincube::User {
            id: 7,
            email: "plans@example.invalid".into(),
            email_verified: Some(true),
            display_name: None,
        });
        acct.step = ConnectFlowStep::Dashboard;
        acct.plan = Some(ConnectPlan {
            plan: PlanTier::Pro,
            status: PlanStatus::Active,
            renewal_at: None,
            entitlements: PlanEntitlements::default(),
            billing_cycle: Some(BillingCycle::Annual),
            plan_provenance: None,
            pending_plan: None,
            pending_plan_at: None,
            pending_billing_cycle: None,
            payment_method: None,
            auto_renew: Some(true),
            next_charge_at: None,
            next_charge_amount: None,
            grace_ends_at: None,
        });
    }

    #[test]
    fn recovery_kit_runs_on_own_screen_and_returns_to_backup_protection() {
        with_runtime("cdsk68-recovery-kit", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            crate::app::shell_tests::signed_in_connect_for_shell(&mut app);
            app.cache_mut().connect_authenticated = true;
            app.cache_mut().current_cube_server_id = Some(42);
            app.global_settings_mut_for_tests().recovery_kit.status = Some(RecoveryKitStatus {
                has_recovery_kit: false,
                has_encrypted_seed: false,
                has_encrypted_wallet_descriptor: false,
                encryption_scheme: String::new(),
                created_at: None,
                updated_at: None,
                owner_self: None,
                min_envelope_version: None,
            });
            let (mut gui, pane_id) = gui_with_app(path, app);

            // Open Settings › Cube › Backup & protection.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::BackupProtection
            );

            // Start Recovery Kit wizard: Settings closes and remembers Backup & protection.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::RecoveryKit(RecoveryKitMessage::Start(
                    RecoveryKitMode::Create,
                ))),
            ))));
            assert!(
                gui.settings.sheet.is_none(),
                "Recovery Kit wizard must close the Settings sheet"
            );
            let target = gui
                .settings
                .return_target
                .as_ref()
                .expect("return target saved");
            assert_eq!(target.area, Area::Cube);
            assert_eq!(target.section, Section::BackupProtection);
            assert_eq!(target.flow, OwnScreenFlow::RecoveryKit);

            // Settings shortcut is blocked while the own-screen flow is active.
            drop(gui.update(Message::KeyPressed(crate::gui::Key::Settings)));
            assert!(gui.settings.sheet.is_none());

            // Pressing Escape cancels PIN entry and returns to Settings › Cube › Backup & protection.
            press_escape(&mut gui);
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Esc from Recovery Kit must reopen Settings");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
            assert!(gui.settings.return_target.is_none());

            // Start again, move to Removing (Esc must be ignored), then Completed → DismissCompleted reopens.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::RecoveryKit(RecoveryKitMessage::Start(
                    RecoveryKitMode::Create,
                ))),
            ))));
            assert!(gui.settings.sheet.is_none());
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.global_settings_mut_for_tests().recovery_kit.flow = RecoveryKitState::Removing;
            }
            press_escape(&mut gui);
            assert!(
                gui.settings.sheet.is_none(),
                "Escape during Removing must not cancel or reopen Settings"
            );

            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.global_settings_mut_for_tests().recovery_kit.flow =
                    RecoveryKitState::Completed {
                        updated_at: "2026-12-11T00:00:00Z".into(),
                        now_has_seed: true,
                        now_has_descriptor: false,
                    };
            }
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Settings(SettingsMessage::RecoveryKit(
                    RecoveryKitMessage::DismissCompleted,
                )),
            );
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("DismissCompleted must reopen Settings");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
        });
    }

    #[test]
    fn recovery_phrase_runs_on_own_screen_and_returns_to_backup_protection() {
        with_runtime("cdsk68-recovery-phrase", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::BackupMasterSeed(
                    BackupWalletMessage::Start,
                )),
            ))));
            assert!(
                gui.settings.sheet.is_none(),
                "Recovery phrase must close Settings"
            );
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::RecoveryPhrase
            );

            // Cancel via Escape returns to Settings › Cube › Backup & protection.
            press_escape(&mut gui);
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Esc from recovery phrase must reopen Settings");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);

            // Done path: Complete from Completed returns to Settings › Cube › Backup & protection.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::BackupMasterSeed(
                    BackupWalletMessage::Start,
                )),
            ))));
            assert!(gui.settings.sheet.is_none());
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                let datadir = CoincubeDirectory::new(path.to_path_buf());
                app.global_settings_mut_for_tests()
                    .set_backup_state_for_tests(&datadir, BackupSeedState::Completed);
            }
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Settings(SettingsMessage::BackupMasterSeed(
                    BackupWalletMessage::Complete,
                )),
            );
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Complete must reopen Settings");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
        });
    }

    #[test]
    fn vault_descriptor_runs_on_own_screen_and_returns_to_backup_protection() {
        with_runtime("cdsk68-vault-descriptor", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::VaultDescriptor(
                    VaultDescriptorMessage::Start,
                )),
            ))));
            assert!(gui.settings.sheet.is_none());
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::VaultDescriptor
            );

            // Escape closes Vault descriptor and reopens Settings › Cube › Backup & protection.
            press_escape(&mut gui);
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Esc from Vault descriptor must reopen Settings");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);

            // Start → Show → Close (done) also returns to Backup & protection.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::VaultDescriptor(
                    VaultDescriptorMessage::Start,
                )),
            ))));
            assert!(gui.settings.sheet.is_none());
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Settings(SettingsMessage::VaultDescriptor(
                    VaultDescriptorMessage::Show,
                )),
            );
            assert!(gui.settings.sheet.is_none());
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Settings(SettingsMessage::VaultDescriptor(
                    VaultDescriptorMessage::Close,
                )),
            );
            let sheet = gui.settings.sheet.as_ref().expect("Close reopens Settings");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::BackupProtection);
        });
    }

    #[test]
    fn vault_wallet_copy_review_export_and_register_run_on_own_screen_and_return() {
        with_runtime("cdsk68-vault-wallet-flows", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);

            // 1. Descriptor copy review: ToggleWalletExpert stays in Settings, ReviewDescriptorCopy leaves.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::WalletSigners
            );
            let toggle = gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::ToggleWalletExpert),
            )));
            drain_task_into_gui(&mut gui, toggle);
            assert!(
                gui.settings.sheet.is_some(),
                "ToggleWalletExpert must stay inside Settings"
            );

            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::ReviewDescriptorCopy),
            ))));
            assert!(gui.settings.sheet.is_none());
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::DescriptorCopyReview
            );

            // Esc cancels copy review and returns to Vault › Wallet & signers.
            press_escape(&mut gui);
            let sheet = gui.settings.sheet.as_ref().expect("Esc reopens Settings");
            assert_eq!(sheet.area, Area::Vault);
            assert_eq!(sheet.section, Section::WalletSigners);

            // 2. ConfirmDescriptorCopy (done) also returns to Vault › Wallet & signers.
            let toggle = gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::ToggleWalletExpert),
            )));
            drain_task_into_gui(&mut gui, toggle);
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::ReviewDescriptorCopy),
            ))));
            assert!(gui.settings.sheet.is_none());
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Settings(SettingsMessage::ConfirmDescriptorCopy),
            );
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Confirm reopens Settings");
            assert_eq!(sheet.area, Area::Vault);
            assert_eq!(sheet.section, Section::WalletSigners);

            // 3. ExportEncryptedDescriptor opens on its own screen; cancelled file dialog
            // Path(None) (even without daemon) closes cleanly and reopens Vault › Wallet & signers.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::ExportEncryptedDescriptor),
            ))));
            assert!(gui.settings.sheet.is_none());
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::WalletDescriptorExport
            );
            // Backdrop Close while still in Init (can_close() == false) must NOT dismiss the modal.
            send_app_view(&mut gui, pane_id, ViewMessage::Close);
            assert!(
                gui.settings.sheet.is_none(),
                "view::Message::Close must respect VaultExportModal::can_close()"
            );
            // Cancelled file dialog Path(None) exits cleanly and reopens Settings.
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::ImportExport(ImportExportMessage::Path(None)),
            );
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("cancelled file dialog Path(None) must reopen Settings");
            assert_eq!(sheet.area, Area::Vault);
            assert_eq!(sheet.section, Section::WalletSigners);

            // 4. RegisterWallet opens on its own screen; Esc & Close both return to Vault › Wallet & signers.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::RegisterWallet),
            ))));
            assert!(gui.settings.sheet.is_none());
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::RegisterWallet
            );
            // Top-bar Connect pill and sidebar backup link must be blocked while own-screen flow is active.
            send_app_view(&mut gui, pane_id, ViewMessage::OpenConnectSignIn);
            assert!(
                gui.settings.sheet.is_none(),
                "OpenConnectSignIn must not override an active own-screen flow"
            );
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Menu(Menu::Cube(CubeSubMenu::Settings(
                    crate::app::menu::CubeSettingsOption::Recovery,
                ))),
            );
            assert!(
                gui.settings.sheet.is_none(),
                "sidebar Backup & protection must not override an active own-screen flow"
            );
            press_escape(&mut gui);
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Esc from RegisterWallet reopens Settings");
            assert_eq!(sheet.area, Area::Vault);
            assert_eq!(sheet.section, Section::WalletSigners);
        });
    }

    #[test]
    fn vault_plaintext_export_review_and_modal_handoff_return_to_data_exports() {
        with_runtime("cdsk68-vault-data-exports", |path| {
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectArea(
                    Area::Vault,
                ))),
            );
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::VaultDataExports,
                ))),
            );
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::VaultDataExports
            );

            // ReviewPlaintextDescriptorExport suspends Settings.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::ReviewPlaintextDescriptorExport),
            ))));
            assert!(gui.settings.sheet.is_none());
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::VaultImportExport
            );

            // Escape cancels plaintext review and returns to Vault › Data & exports.
            press_escape(&mut gui);
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Esc from plaintext review reopens Settings");
            assert_eq!(sheet.area, Area::Vault);
            assert_eq!(sheet.section, Section::VaultDataExports);

            // Confirm handoff: Review → ExportPlaintextDescriptor keeps Settings closed
            // across review → export modal, then ImportExportMessage::Close reopens Settings.
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::ReviewPlaintextDescriptorExport),
            ))));
            assert!(gui.settings.sheet.is_none());
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Settings(SettingsMessage::ExportPlaintextDescriptor),
            );
            assert!(
                gui.settings.sheet.is_none(),
                "Settings must stay closed across Review → VaultExportModal handoff"
            );
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::ImportExport(ImportExportMessage::Close),
            );
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Closing VaultExportModal must reopen Settings");
            assert_eq!(sheet.area, Area::Vault);
            assert_eq!(sheet.section, Section::VaultDataExports);
        });
    }

    #[test]
    fn connect_plan_chooser_runs_on_own_screen_from_launcher_and_cube_and_returns() {
        let _guard = crate::app::session::test_guard();
        with_runtime("cdsk68-connect-plan-chooser", |path| {
            // 1. Launcher origin.
            let root = CoincubeDirectory::new(path.to_path_buf());
            let mut gui = super::this_device_tests::launcher_gui(&root);
            let pane_id = gui.focus.unwrap();
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                signed_in_connect_account(&mut home.connect_account);
            }

            drop(gui.open_connect_settings(ConnectSheetSection::PlanBilling, None, false));
            assert_eq!(gui.settings.sheet.as_ref().unwrap().area, Area::Connect);
            assert_eq!(
                gui.settings.sheet.as_ref().unwrap().section,
                Section::PlanBilling
            );

            drop(gui.update(Message::SettingsSheet(super::Message::Connect(
                ConnectSheetMessage::Account(ConnectAccountMessage::ComparePlans(true)),
            ))));
            assert!(
                gui.settings.sheet.is_none(),
                "ComparePlans(true) must close Settings and run on its own screen"
            );
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::ConnectPlanChooser
            );
            let texts = rendered_texts(gui.view());
            assert!(
                !texts.iter().any(|t| t == "This device"),
                "own-screen plan chooser must not render the Settings chrome"
            );

            // Transition to ReviewPlanChange keeps Settings closed.
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Launch(crate::home::Message::View(
                        crate::home::ViewMessage::ConnectSheetAccount(
                            ConnectAccountMessage::ReviewPlanChange(PlanTier::Estate),
                        ),
                    )),
                ),
            )));
            assert!(gui.settings.sheet.is_none());

            // Escape dismisses leavable review/checkout and reopens Settings › Connect › Plan & billing.
            press_escape(&mut gui);
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Esc from plan chooser must reopen Settings");
            assert_eq!(sheet.area, Area::Connect);
            assert_eq!(sheet.section, Section::PlanBilling);

            // 2. Cube origin.
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            signed_in_connect_account(app.connect_sheet_account_mut());
            app.cache_mut().connect_authenticated = true;
            let (mut cube_gui, cube_pane) = gui_with_app(path, app);

            drop(cube_gui.open_connect_settings(ConnectSheetSection::PlanBilling, None, false));
            drop(
                cube_gui.update(Message::SettingsSheet(super::Message::Connect(
                    ConnectSheetMessage::Account(ConnectAccountMessage::ComparePlans(true)),
                ))),
            );
            assert!(cube_gui.settings.sheet.is_none());
            assert_eq!(
                cube_gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::ConnectPlanChooser
            );
            send_app_view(
                &mut cube_gui,
                cube_pane,
                ViewMessage::ConnectAccount(ConnectAccountMessage::ComparePlans(false)),
            );
            let sheet = cube_gui
                .settings
                .sheet
                .as_ref()
                .expect("ComparePlans(false) on Cube must reopen Settings");
            assert_eq!(sheet.area, Area::Connect);
            assert_eq!(sheet.section, Section::PlanBilling);
        });
    }

    #[test]
    fn navigation_tab_switch_and_sign_out_clear_return_target_without_reopening() {
        let _guard = crate::app::session::test_guard();
        with_runtime("cdsk68-clear-return-target", |path| {
            // 1. Sidebar navigation away during Vault descriptor clears return_target and never reopens Settings.
            let (app, _) = crate::app::shell_tests::bitcoin_app(path);
            let (mut gui, pane_id) = gui_with_app(path, app);
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::VaultDescriptor(
                    VaultDescriptorMessage::Start,
                )),
            ))));
            assert!(gui.settings.sheet.is_none());
            assert!(gui.settings.return_target.is_some());

            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Menu(Menu::Cube(CubeSubMenu::Overview)),
            );
            assert!(
                gui.settings.sheet.is_none(),
                "explicit navigation away must not reopen Settings"
            );
            assert!(gui.settings.return_target.is_none());

            // 2. Switching focused tab clears return_target and interrupts the old tab's flow.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::VaultDescriptor(
                    VaultDescriptorMessage::Start,
                )),
            ))));
            let (other_app, _) = crate::app::shell_tests::bitcoin_app(path);
            let pane = gui.panes.get_mut(pane_id).unwrap();
            pane.tabs
                .push(tab::Tab::new(99, tab::State::App(other_app)));
            pane.focused_tab = 1;
            press_escape(&mut gui);
            assert!(gui.settings.sheet.is_none());
            assert!(gui.settings.return_target.is_none());

            // 3. Connect sign-out during plan chooser clears return_target without reopening Settings.
            let root = CoincubeDirectory::new(path.to_path_buf());
            let mut launcher = super::this_device_tests::launcher_gui(&root);
            let lpane = launcher.focus.unwrap();
            let ltab = launcher.panes.get(lpane).unwrap().tabs[0].id;
            if let tab::State::Home(home) =
                &mut launcher.panes.get_mut(lpane).unwrap().tabs[0].state
            {
                signed_in_connect_account(&mut home.connect_account);
            }
            drop(launcher.open_connect_settings(ConnectSheetSection::PlanBilling, None, false));
            drop(
                launcher.update(Message::SettingsSheet(super::Message::Connect(
                    ConnectSheetMessage::Account(ConnectAccountMessage::ComparePlans(true)),
                ))),
            );
            assert!(launcher.settings.sheet.is_none());
            assert!(launcher.settings.return_target.is_some());

            drop(launcher.update(Message::Pane(
                lpane,
                pane::Message::tab(
                    ltab,
                    tab::Message::Launch(crate::home::Message::View(
                        crate::home::ViewMessage::ConnectSheetAccount(
                            ConnectAccountMessage::LogOut,
                        ),
                    )),
                ),
            )));
            assert!(
                launcher.settings.sheet.is_none(),
                "logging out during plan chooser must not reopen Settings"
            );
            assert!(launcher.settings.return_target.is_none());
        });
    }

    #[test]
    fn in_flight_recovery_kit_never_hijacks_other_cube_sections_and_resumes_on_backup() {
        with_runtime("cdsk68-in-flight-recovery-kit-resume", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            crate::app::shell_tests::signed_in_connect_for_shell(&mut app);
            app.cache_mut().connect_authenticated = true;
            app.cache_mut().current_cube_server_id = Some(42);
            app.global_settings_mut_for_tests().recovery_kit.status = Some(RecoveryKitStatus {
                has_recovery_kit: false,
                has_encrypted_seed: false,
                has_encrypted_wallet_descriptor: false,
                encryption_scheme: String::new(),
                created_at: None,
                updated_at: None,
                owner_self: None,
                min_envelope_version: None,
            });
            let (mut gui, pane_id) = gui_with_app(path, app);

            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::RecoveryKit(RecoveryKitMessage::Start(
                    RecoveryKitMode::Create,
                ))),
            ))));
            assert!(
                gui.settings.sheet.is_none(),
                "RecoveryKit Start must suspend Settings"
            );
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.global_settings_mut_for_tests().recovery_kit.flow = RecoveryKitState::Removing;
            }

            // User clicks sidebar Overview while Removing is in flight: flow stays alive
            // for server safety, return_target clears.
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Menu(Menu::Cube(CubeSubMenu::Overview)),
            );
            assert!(gui.settings.sheet.is_none());
            assert!(gui.settings.return_target.is_none());

            // Opening Settings on Display & appearance must NOT be hijacked by Removing.
            drop(gui.open_settings_sheet_at_section(
                None,
                Some(Area::Cube),
                Some(Section::DisplayAppearance),
            ));
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Display & appearance must remain open");
            assert_eq!(sheet.area, Area::Cube);
            assert_eq!(sheet.section, Section::DisplayAppearance);
            let texts = rendered_texts(gui.view());
            assert!(
                texts.iter().any(|t| t == "Cube name"),
                "Display & appearance must show its own content instead of Recovery Kit"
            );

            // Navigating to Backup & protection resumes the active Recovery Kit on its own screen.
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            assert!(
                gui.settings.sheet.is_none(),
                "entering Backup & protection while Recovery Kit is active must resume it on its own screen"
            );
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::RecoveryKit
            );
        });
    }

    #[test]
    fn backgrounded_in_flight_recovery_kit_allows_activity_back_and_vault_own_screen_flows() {
        with_runtime("cdsk68-bg-kit-activity-and-vault-flows", |path| {
            let (mut app, _) = crate::app::shell_tests::bitcoin_app(path);
            crate::app::shell_tests::signed_in_connect_for_shell(&mut app);
            app.cache_mut().connect_authenticated = true;
            app.cache_mut().current_cube_server_id = Some(42);
            app.global_settings_mut_for_tests().recovery_kit.status = Some(RecoveryKitStatus {
                has_recovery_kit: false,
                has_encrypted_seed: false,
                has_encrypted_wallet_descriptor: false,
                encryption_scheme: String::new(),
                created_at: None,
                updated_at: None,
                owner_self: None,
                min_envelope_version: None,
            });
            let (mut gui, pane_id) = gui_with_app(path, app);

            // Start Recovery Kit and move it into an in-flight state.
            drop(gui.open_settings_sheet(None));
            drop(
                gui.update(Message::SettingsSheet(super::Message::SelectSection(
                    Section::BackupProtection,
                ))),
            );
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::RecoveryKit(RecoveryKitMessage::Start(
                    RecoveryKitMode::Create,
                ))),
            ))));
            if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
                app.global_settings_mut_for_tests().recovery_kit.flow = RecoveryKitState::Removing;
            }

            // Sidebar navigation to Activity backgrounds the kit and clears return_target.
            send_app_view(
                &mut gui,
                pane_id,
                ViewMessage::Menu(Menu::Cube(CubeSubMenu::Activity)),
            );
            assert!(gui.settings.return_target.is_none());

            // Open a Spark detail from Activity, then press Back (ViewMessage::Close).
            let receipt = coincube_spark_protocol::PaymentSummary {
                id: "spark-bg-kit".into(),
                amount_sat: 12_345,
                fees_sat: 0,
                token_amount: None,
                token_decimals: None,
                token_ticker: None,
                timestamp: 1_760_000_000,
                status: "completed".into(),
                direction: "receive".into(),
                method: "lightning".into(),
                description: Some("Synthetic receipt".into()),
                details: Default::default(),
            };
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(crate::app::Message::ActivityOpenDetail(
                        crate::app::state::activity::ActivityTarget::Spark(receipt),
                    )),
                ),
            )));
            send_app_view(&mut gui, pane_id, ViewMessage::Close);
            if let tab::State::App(app) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
                assert_eq!(
                    *app.current_menu_for_test(),
                    Menu::Cube(CubeSubMenu::Activity),
                    "Activity detail Back must succeed while Recovery Kit is backgrounded"
                );
            } else {
                panic!("expected App tab");
            }

            // Starting a Vault own-screen flow while Recovery Kit is still Removing in the
            // background must run and dismiss the Vault flow without being hijacked by the kit.
            drop(gui.open_settings_sheet_at_section(
                None,
                Some(Area::Vault),
                Some(Section::VaultDataExports),
            ));
            drop(gui.update(Message::SettingsSheet(super::Message::App(
                ViewMessage::Settings(SettingsMessage::ReviewPlaintextDescriptorExport),
            ))));
            assert!(gui.settings.sheet.is_none());
            assert_eq!(
                gui.settings.return_target.as_ref().unwrap().flow,
                OwnScreenFlow::VaultImportExport,
                "Vault export flow must not be reported as RecoveryKit"
            );
            press_escape(&mut gui);
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Esc from Vault export review must reopen Settings even while Recovery Kit is Removing");
            assert_eq!(sheet.area, Area::Vault);
            assert_eq!(sheet.section, Section::VaultDataExports);
        });
    }
}
