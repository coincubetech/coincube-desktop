//! The unified Settings sheet (CDSK-60): one frame shared by every area.
//!
//! Geometry follows "One frame for every area" in
//! `docs/design/unified-settings/README.md`. Every area is drawn by the same
//! [`view`], so switching areas cannot move the header, the toggle, the
//! section menu or the content column.
//!
//! This piece is the empty shell: each area lists its sections and shows the
//! section title as a placeholder. Later pieces fill the content.

use std::collections::HashMap;

use coincube_ui::locale::copy as localized_copy;
use coincube_ui::{
    component::design::{nav_list, segment, text as design_text, ActionKind},
    font,
    icon::{
        cross_icon, cube_outline_icon, display_icon, person_outline_icon, spark_icon, vault_icon,
    },
    theme,
    widget::{action::Action as FocusableAction, Column, Element, Row, Text},
};
use iced::{advanced::widget::Id, widget::container, Alignment, Length};

use super::OverlayOrigin;

pub const CONTENT_SCROLL_ID: &str = "tenshu.settings.content-scroll";
pub const CLOSE_ID: &str = "tenshu.settings.close";

/// "One frame for every area" (README): the values every area shares.
mod frame {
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

    fn first_section(self) -> Section {
        self.sections()[0]
    }
}

/// One entry of the left section menu. Each belongs to exactly one area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    DisplayAppearance,
    BackupProtection,
    PaymentChecks,
    DataExports,
    BalancesConversion,
    LightningAddress,
    SparkConnections,
    WalletSigners,
    Node,
    VaultConnections,
    VaultDataExports,
    Account,
    PlanBilling,
    Contacts,
    DevicesSecurity,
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
            Section::DataExports | Section::VaultDataExports => "Data & exports",
            Section::BalancesConversion => "Balances & conversion",
            Section::LightningAddress => "Lightning address",
            Section::SparkConnections | Section::VaultConnections => "Connections",
            Section::WalletSigners => "Wallet & signers",
            Section::Node => "Node",
            Section::Account => "Account",
            Section::PlanBilling => "Plan & billing",
            Section::Contacts => "Contacts",
            Section::DevicesSecurity => "Devices & security",
            Section::RecoveryServices => "Recovery services",
            Section::Appearance => "Appearance",
            Section::Launcher => "Launcher",
            Section::BalancesMotion => "Balances & motion",
            Section::Developer => "Developer",
            Section::Diagnostics => "Diagnostics",
            Section::About => "About",
        }
    }

    fn action_id(self) -> String {
        format!("tenshu.settings.section.{self:?}")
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
    /// Whether the toggle in this place offers `area`.
    pub fn offers(&self, area: Area) -> bool {
        toggle_items(self).contains(&ToggleItem::Area(area))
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

/// The toggle, left to right. Inside a Cube: Cube, Spark, Vault, a divider,
/// Connect, This device. In the launcher: Connect, This device.
pub fn toggle_items(place: &Place) -> Vec<ToggleItem> {
    match place {
        Place::Launcher => vec![
            ToggleItem::Area(Area::Connect),
            ToggleItem::Area(Area::ThisDevice),
        ],
        Place::Cube(_) => vec![
            ToggleItem::Area(Area::Cube),
            ToggleItem::Area(Area::Spark),
            ToggleItem::Area(Area::Vault),
            ToggleItem::Divider,
            ToggleItem::Area(Area::Connect),
            ToggleItem::Area(Area::ThisDevice),
        ],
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
    pub fn last_area(&self, place: &Place) -> Area {
        let stored = match place {
            Place::Launcher => self.launcher,
            Place::Cube(id) => self.cubes.get(id).copied(),
        };
        stored
            .filter(|area| place.offers(*area))
            .unwrap_or_else(|| place.first_area())
    }

    pub fn remember(&mut self, place: &Place, area: Area) {
        if !place.offers(area) {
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

/// An open sheet.
#[derive(Debug)]
pub struct SettingsSheet {
    pub origin: OverlayOrigin,
    pub place: Place,
    pub area: Area,
    pub section: Section,
}

impl SettingsSheet {
    /// Opens on the last area shown in `place` and records it as shown.
    pub fn open(origin: OverlayOrigin, place: Place, memory: &mut AreaMemory) -> Self {
        let area = memory.last_area(&place);
        memory.remember(&place, area);
        Self {
            origin,
            place,
            area,
            section: area.first_section(),
        }
    }

    /// Shows `area` if the toggle offers it here, on its first section.
    pub fn select_area(&mut self, area: Area, memory: &mut AreaMemory) {
        if !self.place.offers(area) {
            return;
        }
        if self.area != area {
            self.area = area;
            self.section = area.first_section();
        }
        memory.remember(&self.place, area);
    }

    /// Shows `section` if it belongs to the current area.
    pub fn select_section(&mut self, section: Section) {
        if self.area.sections().contains(&section) {
            self.section = section;
        }
    }
}

/// The GUI's Settings state: the open sheet, if any, and the remembered areas,
/// which outlive the sheet.
#[derive(Debug, Default)]
pub struct SettingsState {
    pub sheet: Option<SettingsSheet>,
    pub memory: AreaMemory,
}

#[derive(Debug, Clone)]
pub enum Message {
    FocusAction(Id),
    SelectArea(Area),
    SelectSection(Section),
    Close,
}

pub fn view(sheet: &SettingsSheet) -> Element<'_, Message> {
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
            .push(toggle(&sheet.place, sheet.area))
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
    .height(Length::Fixed(frame::HEADER_HEIGHT))
    .center_y(Length::Fixed(frame::HEADER_HEIGHT))
    .width(Length::Fill);

    let sections = sheet.area.sections().iter().map(|section| {
        segment(
            section.action_id(),
            *section,
            localized_copy(section.label()),
        )
    });
    let menu = container(
        nav_list(sections, Some(sheet.section), Message::FocusAction)
            .on_select(Message::SelectSection),
    )
    .padding(frame::MENU_PADDING)
    .width(Length::Fixed(frame::MENU_WIDTH))
    .height(Length::Fill);

    let content = iced::widget::scrollable(
        container(
            container(
                Column::new().push(
                    iced::widget::text(localized_copy(sheet.section.label()))
                        .size(frame::SECTION_TITLE_SIZE)
                        .line_height(iced::widget::text::LineHeight::Relative(
                            frame::SECTION_TITLE_LINE_HEIGHT,
                        ))
                        .font(font::SEMIBOLD)
                        .style(theme::design::text::ink),
                ),
            )
            .max_width(frame::CONTENT_MAX_WIDTH),
        )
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

/// The area toggle: a 2px inset group of 30px items; the current item takes
/// the selected fill and semibold text.
fn toggle<'a>(place: &Place, current: Area) -> Element<'a, Message> {
    let row = toggle_items(place).into_iter().fold(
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
    let label = iced::widget::text(localized_copy(area.label()))
        .size(frame::TOGGLE_TEXT_SIZE)
        .font(if selected {
            font::SEMIBOLD
        } else {
            font::MEDIUM
        });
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
        .height(Length::Fixed(1.0))
        .style(theme::design::control::divider)
        .into()
}

fn vertical_rule<'a>() -> Element<'a, Message> {
    container(iced::widget::Space::new())
        .width(Length::Fixed(1.0))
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

    #[test]
    fn escape_closes_the_sheet() {
        use super::super::{CoincubeDirectory, GlobalSettings, Key, Message as GuiMessage};
        let _guard = crate::app::session::test_guard();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _enter = runtime.enter();
        let path =
            std::env::temp_dir().join(format!("tenshu-settings-escape-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).unwrap();
        let root = CoincubeDirectory::new(path.clone());
        GlobalSettings::load_or_initialize_preferences(&root).unwrap();
        let mut gui = super::super::app_preferences_sheet_tests::launcher_gui(&root);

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

        drop(gui);
        let _ = std::fs::remove_dir_all(path);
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
