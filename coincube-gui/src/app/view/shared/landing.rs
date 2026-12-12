//! Pure presentation pieces shared by the four wallet landing routes.
//!
//! Callers decide visibility, units, rates, and availability before constructing
//! an `AmountCell`. This module never reads preferences or interprets token units.

use coincube_ui::{
    component::{
        design::BalanceTier,
        text::{text, Text as _, P1_SIZE, P2_SIZE},
    },
    font::{MEDIUM, SEMIBOLD},
    theme,
    widget::{action::Action, Column, ColumnExt, Element, Row, RowExt, Text},
};
use iced::{
    advanced::widget::Id,
    widget::{button, container, text::Wrapping},
    Alignment, Length,
};

pub fn landing_control_id(cube: &str, wallet: &str, control: &str) -> Id {
    Id::from(format!(
        "tenshu.overview.{}:{}:{}:{}:{}:{}",
        cube.len(),
        cube,
        wallet.len(),
        wallet,
        control.len(),
        control,
    ))
}

/// Neutral wallet card used on the hub; the orange accent belongs to actions.
/// A panel fill with no outline (V4): the fill against the page is the edge.
pub fn landing_card_style(theme: &theme::Theme) -> container::Style {
    container::Style {
        background: Some(iced::Background::Color(theme.colors.shell.panel)),
        border: iced::Border {
            radius: 16.0.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Quiet rectangular control for secondary wallet-page navigation.
pub fn landing_subtle_button_style(theme: &theme::Theme, status: button::Status) -> button::Style {
    button::Style {
        background: Some(iced::Background::Color(
            if matches!(status, button::Status::Hovered | button::Status::Pressed) {
                theme.colors.shell.hover
            } else {
                theme.colors.shell.background
            },
        )),
        text_color: theme.colors.shell.ink,
        border: iced::Border {
            color: theme.colors.shell.line,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}

/// Wallet-page balance is a section of the page, not a second hub card.
pub fn landing_balance_section<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> Element<'a, M> {
    Column::new()
        .spacing(20)
        .width(Length::Fill)
        .push(content)
        .push(iced::widget::rule::horizontal(1))
        .into()
}

/// A landing navigation button using the released keyboard Action behavior.
/// `focus_intent` must route to a whole-tree focus operation in the owner.
pub fn landing_button<'a, M: Clone + 'static>(
    id: impl Into<Id>,
    label: &'static str,
    icon: Option<Text<'a>>,
    focus_intent: fn(Id) -> M,
    press: Option<M>,
    style: fn(&theme::Theme, button::Status) -> button::Style,
) -> Action<'a, M> {
    let label = text(label)
        .font(MEDIUM)
        .align_y(Alignment::Center)
        .align_x(Alignment::Center);
    let content: Element<'a, M> = if let Some(icon) = icon {
        Row::new()
            .spacing(10)
            .align_y(Alignment::Center)
            .push(icon)
            .push(label)
            .into()
    } else {
        label.into()
    };
    Action::new(
        id,
        container(content)
            .align_y(iced::alignment::Vertical::Center)
            .align_x(iced::alignment::Horizontal::Center)
            .width(Length::Fill)
            .padding(5),
        focus_intent,
    )
    .style(style)
    .width(Length::Shrink)
    .on_press_maybe(press)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AmountCell {
    pub primary: String,
    pub secondary: Option<String>,
    /// Nonmonetary status only. A masked cell discards this so callers cannot
    /// accidentally retain an amount-bearing tooltip or accessibility label.
    pub explanation: Option<String>,
    /// The primary is a status word ("Unavailable"), not a figure: drawn at
    /// a quieter size than an amount would be.
    pub status: bool,
}

impl AmountCell {
    pub fn shown(primary: impl Into<String>, secondary: Option<String>) -> Self {
        Self {
            primary: primary.into(),
            secondary,
            explanation: None,
            status: false,
        }
    }

    pub fn unknown(explanation: impl Into<String>) -> Self {
        Self {
            primary: "—".into(),
            secondary: None,
            explanation: Some(explanation.into()),
            status: false,
        }
    }

    pub fn unavailable(explanation: impl Into<String>) -> Self {
        Self {
            primary: coincube_ui::locale::copy("Unavailable").to_owned(),
            secondary: None,
            explanation: Some(explanation.into()),
            status: true,
        }
    }

    pub fn masked() -> Self {
        Self {
            primary: "••••••".into(),
            secondary: None,
            explanation: None,
            status: false,
        }
    }

    pub fn with_explanation(mut self, explanation: impl Into<String>) -> Self {
        self.explanation = Some(explanation.into());
        self
    }

    /// Erases every supplied monetary string, including explanatory text.
    pub fn redact(self) -> Self {
        Self::masked()
    }
}

/// Where an amount cell sits. `Total` is a page's main amount (46px, the
/// design-system [`BalanceTier::Hero`]), `Card` an amount on a wallet card (26px,
/// [`BalanceTier::Card`]), `Row` an amount in a list row.
#[derive(Clone, Copy)]
pub enum AmountTier {
    Total,
    Card,
    Row,
}

pub fn amount_cell<'a, M: 'a>(cell: AmountCell, tier: AmountTier) -> Element<'a, M> {
    let primary = match tier {
        // A status word in the amount's place reads as a heading, not a
        // figure: 20px semibold muted rather than 46 or 26.
        AmountTier::Total | AmountTier::Card if cell.status => {
            coincube_ui::component::design::heading(cell.primary).style(theme::design::text::muted)
        }
        AmountTier::Total | AmountTier::Card => {
            let tier = if matches!(tier, AmountTier::Total) {
                BalanceTier::Hero
            } else {
                BalanceTier::Card
            };
            text(cell.primary)
                .size(tier.figure_size())
                .line_height(iced::widget::text::LineHeight::Relative(
                    tier.figure_line_height(),
                ))
                .font(SEMIBOLD)
                .style(theme::design::text::ink)
        }
        AmountTier::Row => text(cell.primary).size(P1_SIZE).bold(),
    };
    Column::new()
        .align_x(if matches!(tier, AmountTier::Row) {
            Alignment::End
        } else {
            Alignment::Start
        })
        .spacing(3)
        .push(primary.wrapping(Wrapping::WordOrGlyph))
        .push_maybe(cell.secondary.map(|s| {
            text(s)
                .size(P2_SIZE)
                .style(theme::text::secondary)
                .wrapping(Wrapping::WordOrGlyph)
        }))
        .push_maybe(cell.explanation.map(|s| {
            text(s)
                .size(P2_SIZE)
                .style(theme::text::secondary)
                .wrapping(Wrapping::WordOrGlyph)
        }))
        .into()
}

/// The small muted label over a balance (`.kbal { font-size: 13px; color:
/// var(--muted) }`): "Total balance" on Overview, Spark and Vault. A label,
/// not a section title; "Wallets" is the section title.
pub fn balance_label<'a>(content: impl iced::widget::text::IntoFragment<'a>) -> Text<'a> {
    coincube_ui::component::design::body(content)
        .size(BALANCE_LABEL_SIZE)
        .style(theme::design::text::muted)
}

/// `.kbal { font-size: 13px }`.
pub const BALANCE_LABEL_SIZE: f32 = 13.0;

pub fn section_heading<'a, M: 'a>(
    title: &'static str,
    action: Option<Element<'a, M>>,
) -> Row<'a, M> {
    Row::new()
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Length::Fill)
        .push(coincube_ui::component::design::text::heading(title))
        .push(iced::widget::Space::new().width(Length::Fill))
        .push_maybe(action)
}

#[cfg(test)]
pub(crate) mod capture {
    use super::*;
    use coincube_ui::font;
    use iced::advanced::{
        layout,
        renderer::Headless,
        widget::{operation, operation::focusable, operation::Focusable, Operation, Tree},
        Layout,
    };
    use iced::{keyboard, mouse, Event, Rectangle, Size};

    #[derive(Default)]
    struct TextProbe {
        entries: Vec<(String, Rectangle)>,
        focus: Vec<(Id, Rectangle)>,
        containers: Vec<(Id, Rectangle)>,
    }

    impl Operation for TextProbe {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn text(&mut self, _id: Option<&Id>, bounds: Rectangle, value: &str) {
            self.entries.push((value.to_owned(), bounds));
        }

        fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
            if let Some(id) = id {
                self.containers.push((id.clone(), bounds));
            }
        }

        fn focusable(&mut self, id: Option<&Id>, bounds: Rectangle, _: &mut dyn Focusable) {
            if let Some(id) = id {
                self.focus.push((id.clone(), bounds));
            }
        }
    }

    pub struct Inspection {
        pub text: Vec<(String, Rectangle)>,
        pub focus: Vec<(Id, Rectangle)>,
        /// Containers that carry an id, where they were laid out.
        pub containers: Vec<(Id, Rectangle)>,
        /// Raster images and SVGs the software renderer drew, when the
        /// inspection drew the screen (the `inspect_rendered_*` helpers or a
        /// capture run); `None` when it only laid it out.
        pub images: Option<DrawnImages>,
    }

    /// What a drawn screen put on the software renderer's layers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DrawnImages {
        /// Raster pictures (PNG and other bitmaps), such as the retired ink art.
        pub raster: usize,
        /// SVGs, such as the line Cube or an icon.
        pub vector: usize,
    }

    impl Inspection {
        /// Check the reserved quote area independently of the quote's length.
        pub fn assert_loader_quote_box(
            &self,
            scenario: &str,
            words: (&str, &str),
            status: &str,
            box_size: Size,
            gap: f32,
        ) -> (f32, f32, f32) {
            let cubes = self.turning_cubes();
            assert_eq!(cubes.len(), 1, "{scenario}: one Cube");
            let cube = cubes[0];
            let find = |needle: &str| {
                self.text_bounds(needle)
                    .unwrap_or_else(|| panic!("{}", format!("{scenario}: missing {needle:?}")))
            };
            let said = find(words.0);
            let by = find(words.1);
            let state = find(status);
            let top = cube.y + cube.height + gap;
            let left = cube.center_x() - box_size.width / 2.0;
            let bottom = top + box_size.height;
            assert!(
                (state.y - gap - bottom).abs() <= 0.5,
                "{scenario}: quote box must reserve {} px, Cube {cube:?}, status {state:?}",
                box_size.height
            );
            for (what, bounds) in [("quote", said), ("author", by)] {
                assert!(
                    bounds.y >= top - 0.5 && bounds.y + bounds.height <= bottom + 0.5
                        && bounds.x >= left - 0.5
                        && bounds.x + bounds.width <= left + box_size.width + 0.5,
                    "{}",
                    format!("{scenario}: {what} {bounds:?} exceeds quote box at ({left}, {top}), {box_size:?}")
                );
            }
            assert!(
                said.y + said.height <= by.y,
                "{}",
                format!("{scenario}: author overlaps quote")
            );
            assert!(
                ((said.y - top) - (bottom - by.y - by.height)).abs() <= 0.5,
                "{}",
                format!("{scenario}: quote and author must be vertically centred")
            );
            (cube.y, state.y, by.y + by.height - said.y)
        }

        /// Whether the drawn screen holds no raster image or SVG. Panics when
        /// the inspection did not draw, so the check can never pass vacuously.
        pub fn draws_no_image(&self) -> bool {
            let drawn = self.drawn_images();
            drawn.raster + drawn.vector == 0
        }

        /// What the drawn screen holds. Panics when the inspection did not draw,
        /// so a check on it can never pass vacuously.
        pub fn drawn_images(&self) -> DrawnImages {
            self.images
                .expect("inspect with an inspect_rendered_* helper")
        }

        pub fn contains(&self, needle: &str) -> bool {
            self.text.iter().any(|(value, _)| value.contains(needle))
        }

        /// Fails when a screen rendered under `render_in(Language::Spanish, …)`
        /// still shows English (see `coincube_ui::locale::english_leaks`).
        pub fn assert_spanish(&self, scenario: &str) {
            let leaks =
                coincube_ui::locale::english_leaks(self.text.iter().map(|(v, _)| v.as_str()));
            assert!(
                leaks.is_empty(),
                "{scenario}: English reached a Spanish screen. Route each string through \
                 locale::copy / localized_format! and add it to desktop.es.json:\n  {}",
                leaks.join("\n  ")
            );
        }

        /// Where each turning Cube was laid out. Its canvas reports nothing
        /// to widget operations and is not counted by [`Self::drawn_images`],
        /// so the Cube is found by its container's id.
        /// Turning and still alike: [`Self::still_cubes`] tells them apart.
        pub fn turning_cubes(&self) -> Vec<Rectangle> {
            use coincube_ui::component::design::turning_cube;
            let (turning, still) = (turning_cube::id(), turning_cube::still_id());
            self.containers
                .iter()
                .filter_map(|(id, bounds)| (*id == turning || *id == still).then_some(*bounds))
                .collect()
        }

        /// The Cubes held still on the logo pose (reduced motion, or a
        /// screen that is not loading).
        pub fn still_cubes(&self) -> Vec<Rectangle> {
            self.containers_with(coincube_ui::component::design::turning_cube::still_id())
        }

        /// Where each container carrying `id` was laid out.
        pub fn containers_with(&self, id: Id) -> Vec<Rectangle> {
            self.containers
                .iter()
                .filter_map(|(actual, bounds)| (*actual == id).then_some(*bounds))
                .collect()
        }

        /// The bounds of the first text that contains `needle`.
        pub fn text_bounds(&self, needle: &str) -> Option<Rectangle> {
            self.text
                .iter()
                .find_map(|(value, bounds)| value.contains(needle).then_some(*bounds))
        }

        /// The Cube loader (Robert, 2026-11-27), read top to bottom: one
        /// turning Cube `side` px square, then the quote (`quote`, and its
        /// `attribution` line), then the status, centred on one axis, with
        /// the same gap above and below the quote, and the whole group
        /// (`loader::cube_loader_group_id`) vertically centred in its frame
        /// (`loader::cube_loader_frame_id`).
        pub fn assert_cube_loader(
            &self,
            scenario: &str,
            side: f32,
            quote: &str,
            attribution: &str,
            status: &str,
        ) {
            let cubes = self.turning_cubes();
            assert_eq!(cubes.len(), 1, "{scenario}: one turning Cube, {cubes:?}");
            let cube = cubes[0];
            assert_eq!(
                (cube.width, cube.height),
                (side, side),
                "{scenario}: the Cube's size"
            );
            let find = |needle: &str| {
                self.text_bounds(needle)
                    .unwrap_or_else(|| panic!("{}", format!("{scenario}: no {needle:?}")))
            };
            let (said, by, state) = (find(quote), find(attribution), find(status));
            assert!(
                cube.y + cube.height <= said.y,
                "{}",
                format!("{scenario}: the Cube {cube:?} must sit above the quote {said:?}")
            );
            assert!(
                said.y + said.height <= by.y && by.y + by.height <= state.y,
                "{}",
                format!(
                    "{scenario}: the quote {said:?} and its attribution {by:?} must sit above \
                 the status {state:?}"
                )
            );
            let above = said.y - (cube.y + cube.height);
            let below = state.y - (by.y + by.height);
            assert!(
                (above - below).abs() <= 1.0,
                "{}",
                format!("{scenario}: {above} px above the quote but {below} px below it")
            );
            let one = |id: Id, what: &str| {
                let found = self.containers_with(id);
                assert_eq!(found.len(), 1, "{scenario}: one {what}, {found:?}");
                found[0]
            };
            let group = one(crate::loader::cube_loader_group_id(), "Cube loader group");
            let frame = one(crate::loader::cube_loader_frame_id(), "Cube loader frame");
            // Summing nested f32 bounds can differ by a few ULPs at touching edges.
            let rounding_tolerance = 0.001;
            assert!(
                group.y <= cube.y + rounding_tolerance
                    && state.y + state.height <= group.y + group.height + rounding_tolerance,
                "{}",
                format!("{scenario}: the group {group:?} holds the Cube {cube:?} and the status {state:?}")
            );
            let middle = |r: Rectangle| r.y + r.height / 2.0;
            assert!(
                (middle(group) - middle(frame)).abs() <= 1.0,
                "{}",
                format!("{scenario}: the group {group:?} is centred in its frame {frame:?}")
            );
            let centre = |r: Rectangle| r.x + r.width / 2.0;
            for (what, bounds) in [("quote", said), ("status", state)] {
                assert!(
                    (centre(cube) - centre(bounds)).abs() <= 1.0,
                    "{}",
                    format!(
                        "{scenario}: the Cube {cube:?} and the {what} {bounds:?} share a centre"
                    )
                );
            }
        }

        pub fn has_focus(&self, id: Id) -> bool {
            self.focus.iter().any(|(actual, _)| actual == &id)
        }

        pub fn right_aligned(&self, primary: &str, secondary: &str) -> bool {
            let right = |needle: &str| {
                self.text.iter().find_map(|(value, bounds)| {
                    (value == needle).then_some(bounds.x + bounds.width)
                })
            };
            match (right(primary), right(secondary)) {
                (Some(a), Some(b)) => (a - b).abs() <= 4.0,
                _ => false,
            }
        }
    }

    /// Draws the actual production presenter at the dashboard's measured
    /// 8/10 content width. No App/Gui, live wallet, session or OS window exists.
    /// Screenshots are optional and always labeled content-only synthetic.
    pub fn inspect<M: 'static>(
        scenario: &str,
        content: Element<'_, M>,
        outer: (u32, u32),
        appearance: &str,
        theme: theme::Theme,
    ) -> Inspection {
        let sidebar = if outer.0 <= 1100 { 208.0 } else { 248.0 };
        let width = (((outer.0 as f32 - sidebar) * 0.8).floor() as u32).max(1);
        inspect_at_width(scenario, content, outer, appearance, theme, width)
    }

    /// The Launcher fills the window rather than the dashboard's 8/10 pane.
    /// Its content-only fixture uses the actual 1024px minimum width.
    pub fn inspect_full_window<M: 'static>(
        scenario: &str,
        content: Element<'_, M>,
        outer: (u32, u32),
        appearance: &str,
        theme: theme::Theme,
    ) -> Inspection {
        inspect_at_width(scenario, content, outer, appearance, theme, outer.0)
    }

    /// Exercise layout and actual software drawing, including style closures
    /// and canvases, without changing process-wide screenshot settings.
    pub fn inspect_rendered_full_window<M: 'static>(
        scenario: &str,
        content: Element<'_, M>,
        outer: (u32, u32),
        appearance: &str,
        theme: theme::Theme,
    ) -> Inspection {
        inspect_sized(
            scenario,
            content,
            outer,
            appearance,
            theme,
            (outer.0, outer.1.saturating_sub(100).max(1)),
            InspectionMode::DrawScroll,
        )
    }

    /// Draw a screen with its own scrolling panes at a finite fill height.
    pub fn inspect_rendered_filled<M: 'static>(
        scenario: &str,
        content: Element<'_, M>,
        outer: (u32, u32),
        appearance: &str,
        theme: theme::Theme,
    ) -> Inspection {
        inspect_sized(
            scenario,
            content,
            outer,
            appearance,
            theme,
            outer,
            InspectionMode::DrawFill,
        )
    }

    enum InspectionMode {
        LayoutScroll,
        LayoutFill,
        DrawScroll,
        DrawFill,
    }

    /// Activity and payment forms use the wide dashboard body rather than the
    /// ordinary 8/10 content width. Match its measured shell width in captures.
    pub fn inspect_wide_content<M: 'static>(
        scenario: &str,
        content: Element<'_, M>,
        outer: (u32, u32),
        appearance: &str,
        theme: theme::Theme,
        content_width: u32,
    ) -> Inspection {
        inspect_at_width(scenario, content, outer, appearance, theme, content_width)
    }

    /// A screen that fills its area (Activity's pinned header over its
    /// own scrolling panes), laid out at `width` × `height` with no outer
    /// scroll, which would collapse its fill height.
    pub fn inspect_filled<M: 'static>(
        scenario: &str,
        content: Element<'_, M>,
        outer: (u32, u32),
        appearance: &str,
        theme: theme::Theme,
        (width, height): (u32, u32),
    ) -> Inspection {
        inspect_sized(
            scenario,
            content,
            outer,
            appearance,
            theme,
            (width, height),
            InspectionMode::LayoutFill,
        )
    }

    fn inspect_at_width<M: 'static>(
        scenario: &str,
        content: Element<'_, M>,
        outer: (u32, u32),
        appearance: &str,
        theme: theme::Theme,
        width: u32,
    ) -> Inspection {
        let height = outer.1.saturating_sub(100).max(1);
        inspect_sized(
            scenario,
            content,
            outer,
            appearance,
            theme,
            (width, height),
            InspectionMode::LayoutScroll,
        )
    }

    fn inspect_sized<M: 'static>(
        scenario: &str,
        content: Element<'_, M>,
        outer: (u32, u32),
        appearance: &str,
        theme: theme::Theme,
        (width, height): (u32, u32),
        mode: InspectionMode,
    ) -> Inspection {
        for bytes in font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        let size = Size::new(width as f32, height.max(1) as f32);
        let mut renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(16.0),
            Some("tiny-skia"),
        ))
        .expect("software renderer for a synthetic R06a presenter");
        let mut element: Element<'_, M> =
            if !matches!(mode, InspectionMode::LayoutFill | InspectionMode::DrawFill) {
                iced::widget::scrollable(content)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .into()
            } else {
                content
            };
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, size),
        );
        assert!(
            node.size().width <= size.width + 1.0,
            "{}: root width overflow",
            scenario
        );
        let mut probe = TextProbe::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut probe);
        for (value, bounds) in &probe.entries {
            assert!(
                bounds.x >= -1.0 && bounds.x + bounds.width <= width as f32 + 1.0,
                "{} {} {:?}: text {:?} at {:?} exceeds {}px content width",
                scenario,
                appearance,
                outer,
                value,
                bounds,
                width
            );
        }
        let capture_directory = std::env::var("R06A_CAPTURE_DIR").ok();
        let mut images = None;
        if matches!(mode, InspectionMode::DrawScroll | InspectionMode::DrawFill)
            || capture_directory.is_some()
        {
            let viewport = Rectangle::with_size(size);
            element.as_widget_mut().update(
                &mut tree,
                &iced::Event::Window(iced::window::Event::RedrawRequested(
                    std::time::Instant::now(),
                )),
                Layout::new(&node),
                mouse::Cursor::Unavailable,
                &renderer,
                &mut iced::advanced::clipboard::Null,
                &mut iced::advanced::Shell::new(&mut Vec::new()),
                &viewport,
            );
            element.as_widget().draw(
                &tree,
                &mut renderer,
                &theme,
                &iced::advanced::renderer::Style {
                    text_color: theme.colors.text.primary,
                },
                Layout::new(&node),
                mouse::Cursor::Unavailable,
                &viewport,
            );
            images = Some(drawn_images(&mut renderer));
            let pixels = renderer.screenshot(
                Size::new(width, height),
                1.0,
                theme.colors.general.background,
            );
            assert_eq!(pixels.len(), width as usize * height as usize * 4);
            if matches!(mode, InspectionMode::DrawScroll | InspectionMode::DrawFill) {
                assert!(
                    pixels.chunks_exact(4).any(|pixel| pixel != &pixels[..4]),
                    "{}: rendered screen is blank",
                    scenario
                );
            }
            if let Some(directory) = capture_directory {
                std::fs::create_dir_all(&directory).expect("create disposable capture directory");
                let filename = format!(
                    "{scenario}-{appearance}-{}x{}-content-only-synthetic.png",
                    outer.0, outer.1
                );
                image::save_buffer(
                    std::path::Path::new(&directory).join(filename),
                    &pixels,
                    width,
                    height,
                    image::ColorType::Rgba8,
                )
                .expect("save synthetic R06a presenter capture");
            }
        }
        Inspection {
            text: probe.entries,
            focus: probe.focus,
            containers: probe.containers,
            images,
        }
    }

    /// Counts the raster images and SVGs queued on the software renderer's
    /// layers by the draw that just ran.
    fn drawn_images(renderer: &mut iced::Renderer) -> DrawnImages {
        use iced::advanced::graphics::image::Image;
        let layers = match renderer {
            iced::Renderer::Secondary(software) => software.layers(),
            iced::Renderer::Primary(_) => panic!("inspection asked for tiny-skia"),
        };
        let mut drawn = DrawnImages {
            raster: 0,
            vector: 0,
        };
        for image in layers.iter().flat_map(|layer| layer.images.iter()) {
            match image {
                Image::Raster { .. } => drawn.raster += 1,
                Image::Vector { .. } => drawn.vector += 1,
            }
        }
        drawn
    }

    /// Software-rendered RGBA pixels of `content` at `size`, with the pointer
    /// at `pointer` (if any) so hover styles are drawn, plus the focusable
    /// bounds a pixel check needs to find a control. No App or OS window.
    pub struct Pixels {
        pub rgba: Vec<u8>,
        pub width: u32,
        pub focus: Vec<(Id, Rectangle)>,
    }

    impl Pixels {
        pub fn bounds(&self, id: &Id) -> Rectangle {
            self.focus
                .iter()
                .find_map(|(actual, bounds)| (actual == id).then_some(*bounds))
                .unwrap_or_else(|| panic!("no focusable {:?}", id))
        }

        /// Writes the frame to `$<var>/<name>.png` when `var` is set, for
        /// looking at a drawn check against its board.
        pub fn save_if(&self, var: &str, name: &str) {
            let Ok(directory) = std::env::var(var) else {
                return;
            };
            std::fs::create_dir_all(&directory).unwrap();
            let height = self.rgba.len() as u32 / 4 / self.width;
            image::RgbaImage::from_raw(self.width, height, self.rgba.clone())
                .expect("frame size")
                .save(std::path::Path::new(&directory).join(format!("{}.png", name)))
                .unwrap();
        }

        pub fn at(&self, x: u32, y: u32) -> iced::Color {
            let i = (y * self.width + x) as usize * 4;
            iced::Color::from_rgb8(self.rgba[i], self.rgba[i + 1], self.rgba[i + 2])
        }
    }

    pub fn render_pixels<M: 'static>(
        content: Element<'_, M>,
        size: (u32, u32),
        theme: &theme::Theme,
        pointer: Option<iced::Point>,
    ) -> Pixels {
        render(content, size, theme, pointer, false)
    }

    /// [`render_pixels`], with the content's overlay (a dialog laid over the
    /// window, an open menu) drawn on top as the window would show it.
    pub fn render_pixels_with_overlay<M: 'static>(
        content: Element<'_, M>,
        size: (u32, u32),
        theme: &theme::Theme,
    ) -> Pixels {
        render(content, size, theme, None, true)
    }

    fn render<M: 'static>(
        content: Element<'_, M>,
        (width, height): (u32, u32),
        theme: &theme::Theme,
        pointer: Option<iced::Point>,
        with_overlay: bool,
    ) -> Pixels {
        for bytes in font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        let size = Size::new(width as f32, height as f32);
        let mut renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(16.0),
            Some("tiny-skia"),
        ))
        .expect("software renderer");
        let mut element = content;
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, size),
        );
        let mut probe = TextProbe::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut probe);
        let cursor = pointer.map_or(mouse::Cursor::Unavailable, mouse::Cursor::Available);
        let viewport = Rectangle::with_size(size);
        if let Some(point) = pointer {
            element.as_widget_mut().update(
                &mut tree,
                &Event::Mouse(mouse::Event::CursorMoved { position: point }),
                Layout::new(&node),
                cursor,
                &renderer,
                &mut iced::advanced::clipboard::Null,
                &mut iced::advanced::Shell::new(&mut Vec::new()),
                &viewport,
            );
        }
        element.as_widget_mut().update(
            &mut tree,
            &Event::Window(iced::window::Event::RedrawRequested(
                std::time::Instant::now(),
            )),
            Layout::new(&node),
            cursor,
            &renderer,
            &mut iced::advanced::clipboard::Null,
            &mut iced::advanced::Shell::new(&mut Vec::new()),
            &viewport,
        );
        element.as_widget().draw(
            &tree,
            &mut renderer,
            theme,
            &iced::advanced::renderer::Style {
                text_color: theme.colors.text.primary,
            },
            Layout::new(&node),
            cursor,
            &viewport,
        );
        if with_overlay {
            use iced::advanced::Renderer as _;
            let style = iced::advanced::renderer::Style {
                text_color: theme.colors.text.primary,
            };
            if let Some(mut overlay) = element.as_widget_mut().overlay(
                &mut tree,
                Layout::new(&node),
                &renderer,
                &viewport,
                iced::Vector::ZERO,
            ) {
                let overlay_node = overlay.as_overlay_mut().layout(&renderer, size);
                // Settle the overlay's own entrance animations, as a window
                // would a moment after it opened.
                overlay.as_overlay_mut().update(
                    &Event::Window(iced::window::Event::RedrawRequested(
                        std::time::Instant::now() + std::time::Duration::from_secs(2),
                    )),
                    Layout::new(&overlay_node),
                    cursor,
                    &renderer,
                    &mut iced::advanced::clipboard::Null,
                    &mut iced::advanced::Shell::new(&mut Vec::new()),
                );
                renderer.with_layer(viewport, |renderer| {
                    overlay.as_overlay().draw(
                        renderer,
                        theme,
                        &style,
                        Layout::new(&overlay_node),
                        cursor,
                    );
                });
            }
        }
        Pixels {
            rgba: renderer.screenshot(Size::new(width, height), 1.0, theme.colors.shell.panel),
            width,
            focus: probe.focus,
        }
    }

    /// Exercise a real presenter tree with the shell's focus operation and
    /// either Enter or a complete primary-pointer click at the Action bounds.
    pub fn activate<M: Clone + 'static>(
        content: Element<'_, M>,
        target: Id,
        outer: (u32, u32),
        pointer: bool,
    ) -> Vec<M> {
        activate_with_key(content, target, outer, pointer, keyboard::key::Named::Enter)
    }

    /// Like `activate`, but exercises a specific activation key on a focused
    /// production Action. The pointer path ignores `key`.
    pub fn activate_with_key<M: Clone + 'static>(
        content: Element<'_, M>,
        target: Id,
        outer: (u32, u32),
        pointer: bool,
        key: keyboard::key::Named,
    ) -> Vec<M> {
        for bytes in font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        let sidebar = if outer.0 <= 1100 { 208.0 } else { 248.0 };
        let size = Size::new(
            ((outer.0 as f32 - sidebar) * 0.8).floor(),
            outer.1.saturating_sub(100) as f32,
        );
        let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(16.0),
            Some("tiny-skia"),
        ))
        .unwrap();
        let mut element: Element<'_, M> = iced::widget::scrollable(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .into();
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, size),
        );
        let mut operation: Box<dyn Operation<()>> =
            Box::new(focusable::focus::<()>(target.clone()));
        loop {
            element.as_widget_mut().operate(
                &mut tree,
                Layout::new(&node),
                &renderer,
                &mut operation::black_box(operation.as_mut()),
            );
            match operation.finish() {
                operation::Outcome::None | operation::Outcome::Some(()) => break,
                operation::Outcome::Chain(next) => operation = next,
            }
        }
        let mut probe = TextProbe::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut probe);
        let bounds = probe
            .focus
            .iter()
            .find_map(|(id, bounds)| (id == &target).then_some(*bounds))
            .expect("production Action focus target");
        let cursor = if pointer {
            mouse::Cursor::Available(bounds.center())
        } else {
            mouse::Cursor::Unavailable
        };
        let events = if pointer {
            vec![
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            ]
        } else {
            let key = keyboard::Key::Named(key);
            let physical_key =
                keyboard::key::Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
            vec![
                Event::Keyboard(keyboard::Event::KeyPressed {
                    key: key.clone(),
                    modified_key: key.clone(),
                    physical_key,
                    location: keyboard::Location::Standard,
                    modifiers: keyboard::Modifiers::empty(),
                    text: None,
                    repeat: false,
                }),
                Event::Keyboard(keyboard::Event::KeyReleased {
                    key: key.clone(),
                    modified_key: key,
                    physical_key,
                    location: keyboard::Location::Standard,
                    modifiers: keyboard::Modifiers::empty(),
                }),
            ]
        };
        let mut messages = Vec::new();
        for event in events {
            element.as_widget_mut().update(
                &mut tree,
                &event,
                Layout::new(&node),
                cursor,
                &renderer,
                &mut iced::advanced::clipboard::Null,
                &mut iced::advanced::Shell::new(&mut messages),
                &Rectangle::with_size(size),
            );
        }
        messages
    }

    /// A complete primary-pointer click at the centre of the `nth` text
    /// that reads exactly `needle`: a press on plain content, where no
    /// Action sits, as on a card's surface.
    pub fn click_text<M: Clone + 'static>(
        content: Element<'_, M>,
        needle: &str,
        nth: usize,
        outer: (u32, u32),
    ) -> Vec<M> {
        for bytes in font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        let sidebar = if outer.0 <= 1100 { 208.0 } else { 248.0 };
        let size = Size::new(
            ((outer.0 as f32 - sidebar) * 0.8).floor(),
            outer.1.saturating_sub(100) as f32,
        );
        let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(16.0),
            Some("tiny-skia"),
        ))
        .unwrap();
        let mut element: Element<'_, M> = iced::widget::scrollable(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .into();
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, size),
        );
        let mut probe = TextProbe::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut probe);
        let bounds = probe
            .entries
            .iter()
            .filter(|(value, _)| value == needle)
            .nth(nth)
            .map(|(_, bounds)| *bounds)
            .unwrap_or_else(|| panic!("text {:?} #{} in the presenter", needle, nth));
        let cursor = mouse::Cursor::Available(bounds.center());
        let mut messages = Vec::new();
        for event in [
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        ] {
            element.as_widget_mut().update(
                &mut tree,
                &event,
                Layout::new(&node),
                cursor,
                &renderer,
                &mut iced::advanced::clipboard::Null,
                &mut iced::advanced::Shell::new(&mut messages),
                &Rectangle::with_size(size),
            );
        }
        messages
    }
}

#[cfg(test)]
mod card_style_tests {
    use super::*;

    /// The hub and wallet cards are a panel fill with no outline (V4), and
    /// the fill differs from the page in both themes.
    #[test]
    fn landing_card_has_no_border_and_reads_on_the_page() {
        for (name, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            let style = landing_card_style(&theme);
            assert_eq!(style.border.width, 0.0, "{name}");
            assert_eq!(
                style.background,
                Some(iced::Background::Color(theme.colors.shell.panel)),
                "{name}"
            );
            let separation = coincube_ui::theme::design::separation::delta_e(
                theme.colors.shell.panel,
                theme.colors.shell.background,
            );
            assert!(
                separation >= coincube_ui::theme::design::separation::JUST_NOTICEABLE_DELTA_E,
                "{}: card on page is only {} apart",
                name,
                separation
            );
        }
    }

    /// Page-head secondary actions (Transfer, Swap, Tools, Wallet settings,
    /// "Back to …") are outlined with no fill at rest, per the button rule.
    #[test]
    fn page_head_secondaries_have_no_fill_at_rest() {
        use coincube_ui::theme::design::button::{action, ActionKind, ActionShape};
        for theme in [theme::Theme::dark(), theme::Theme::light()] {
            for shape in [ActionShape::Compact, ActionShape::Chip] {
                let rest = action(&theme, button::Status::Active, ActionKind::Secondary, shape);
                assert_eq!(rest.background, None, "{shape:?}");
                assert_eq!(rest.border.width, 1.0, "{shape:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::AmountCell;

    #[test]
    fn masking_erases_primary_secondary_and_explanation() {
        let cell = AmountCell::shown("42 BTC", Some("$123".into()))
            .with_explanation("42 BTC available at current rate")
            .redact();
        assert_eq!(cell, AmountCell::masked());
        assert!(!format!("{cell:?}").contains("42"));
        assert!(!format!("{cell:?}").contains("123"));
    }

    #[test]
    fn unknown_and_zero_are_distinct() {
        let unknown = AmountCell::unknown("History is still loading");
        let known_zero = AmountCell::shown("0 SATS", None);
        assert_ne!(unknown, known_zero);
        assert_eq!(unknown.primary, "—");
    }
}
