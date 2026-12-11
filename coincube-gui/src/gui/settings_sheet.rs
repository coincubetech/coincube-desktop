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
    // The design's 88px header includes its bottom rule.
    .center_y(Length::Fixed(frame::HEADER_HEIGHT - frame::RULE_WIDTH))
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
    // Likewise, the 232px menu includes its right rule.
    .width(Length::Fixed(frame::MENU_WIDTH - frame::RULE_WIDTH))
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
                let mut element = view(&sheet);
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
            let mut gui = super::super::app_preferences_sheet_tests::launcher_gui(&root);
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
            let mut gui = super::super::app_preferences_sheet_tests::launcher_gui(&root);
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
            assert_eq!(
                ids.0, expected,
                "only Settings controls enter the Tab order"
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
