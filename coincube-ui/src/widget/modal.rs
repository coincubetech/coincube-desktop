/// modal widget from https://github.com/iced-rs/iced/blob/master/examples/modal/
use iced::advanced::layout::{self, Layout};
use iced::advanced::overlay;
use iced::advanced::renderer;
use iced::advanced::widget::{self, Tree, Widget};
use iced::advanced::{self, Clipboard, Shell};
use iced::alignment::Alignment;
use iced::keyboard::{self, key};
use iced::mouse;
use iced::{Color, Element, Event, Length, Point, Rectangle, Size, Vector};

/// A widget that centers a modal element over some base element
pub struct Modal<'a, Message, Theme, Renderer> {
    base: Element<'a, Message, Theme, Renderer>,
    /// `None` is a closed modal: the widget is then transparent and the base
    /// behaves exactly as if it were mounted on its own.
    modal: Option<Element<'a, Message, Theme, Renderer>>,
    on_blur: Option<Message>,
    cover_window: bool,
    /// The scrim takes every pointer event over it, so nothing beneath (a
    /// sibling layer, pane chrome) can be clicked through the dim.
    opaque: bool,
}

/// The gap a window-covering modal keeps from the window's edges.
pub const WINDOW_MARGIN: f32 = 24.0;

/// The id of a container in the base that a modal's scrim leaves undimmed:
/// the Cube's top bar, which carries the test-network tag. A dialog over a
/// Cube page must not dim the only sign that its coins have no value
/// (Phase 2 S1), so the bar stays as bright as it is without the dialog.
pub const UNDIMMED_ID: &str = "coincube.modal.undimmed";

/// Finds the bounds of the base's [`UNDIMMED_ID`] container, if it has one.
#[derive(Default)]
struct FindUndimmed(Option<Rectangle>);

impl widget::Operation for FindUndimmed {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn widget::Operation)) {
        if self.0.is_none() {
            operate(self);
        }
    }

    fn container(&mut self, id: Option<&widget::Id>, bounds: Rectangle) {
        if self.0.is_none() && id.is_some_and(|id| *id == widget::Id::new(UNDIMMED_ID)) {
            self.0 = Some(bounds);
        }
    }
}

/// The parts of `area` outside `hole`, as at most four rectangles.
fn around(area: Rectangle, hole: Option<Rectangle>) -> Vec<Rectangle> {
    let Some(hole) = hole.and_then(|hole| area.intersection(&hole)) else {
        return vec![area];
    };
    let (left, top) = (area.x, area.y);
    let (right, bottom) = (area.x + area.width, area.y + area.height);
    let (h_left, h_top) = (hole.x, hole.y);
    let (h_right, h_bottom) = (hole.x + hole.width, hole.y + hole.height);
    [
        Rectangle::new(Point::new(left, top), Size::new(area.width, h_top - top)),
        Rectangle::new(
            Point::new(left, h_bottom),
            Size::new(area.width, bottom - h_bottom),
        ),
        Rectangle::new(
            Point::new(left, h_top),
            Size::new(h_left - left, hole.height),
        ),
        Rectangle::new(
            Point::new(h_right, h_top),
            Size::new(right - h_right, hole.height),
        ),
    ]
    .into_iter()
    .filter(|r| r.width > 0.0 && r.height > 0.0)
    .collect()
}

impl<'a, Message, Theme, Renderer> Modal<'a, Message, Theme, Renderer> {
    /// Returns a new [`Modal`]
    pub fn new(
        base: impl Into<Element<'a, Message, Theme, Renderer>>,
        modal: impl Into<Element<'a, Message, Theme, Renderer>>,
    ) -> Self {
        Self::optional(base, Some(modal))
    }

    /// Returns a [`Modal`] that is open only while `modal` is `Some`.
    ///
    /// Prefer this to choosing between `base` and `Modal::new(base, ..)`:
    /// the base keeps the same position in the widget tree whether or not
    /// the modal is open, so iced's tree diff preserves its widget state
    /// (scroll offsets, text-input focus) across opening and closing.
    pub fn optional<M>(
        base: impl Into<Element<'a, Message, Theme, Renderer>>,
        modal: Option<M>,
    ) -> Self
    where
        M: Into<Element<'a, Message, Theme, Renderer>>,
    {
        Self {
            base: base.into(),
            modal: modal.map(Into::into),
            on_blur: None,
            cover_window: false,
            opaque: false,
        }
    }

    /// Dims the whole window and lays the modal out against it, less
    /// [`WINDOW_MARGIN`], instead of against the base's bounds. For a base
    /// that is only part of a page (a step inside a scrolled frame), whose
    /// bounds would otherwise clip a taller or wider modal.
    pub fn cover_window(self) -> Self {
        Self {
            cover_window: true,
            ..self
        }
    }

    /// Makes the scrim take every pointer event over it that the modal
    /// leaves, instead of letting a click reach whatever the window draws
    /// beneath (sibling layers of the base, pane chrome). Events outside the
    /// scrim (another pane, when it covers only its base) are left alone.
    pub fn opaque_backdrop(self) -> Self {
        Self {
            opaque: true,
            ..self
        }
    }

    /// Sets the message produced when the background is pressed or Escape is
    /// pressed without being handled by modal content.
    pub fn on_blur(self, on_blur: Option<Message>) -> Self {
        Self { on_blur, ..self }
    }
}

impl<'a, Message, Theme, Renderer> Widget<Message, Theme, Renderer>
    for Modal<'a, Message, Theme, Renderer>
where
    Renderer: advanced::Renderer,
    Message: Clone,
{
    fn children(&self) -> Vec<Tree> {
        std::iter::once(&self.base)
            .chain(self.modal.as_ref())
            .map(Tree::new)
            .collect()
    }

    fn diff(&self, tree: &mut Tree) {
        // The base is always child 0, so opening or closing the modal only
        // adds or drops child 1 and never disturbs the base's state.
        match &self.modal {
            Some(modal) => tree.diff_children(&[&self.base, modal]),
            None => tree.diff_children(&[&self.base]),
        }
    }

    fn size(&self) -> Size<Length> {
        self.base.as_widget().size()
    }

    fn layout(
        &mut self,
        tree: &mut widget::Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.base
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn update(
        &mut self,
        state: &mut widget::Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        // The base is visible beneath the scrim, but cannot receive input
        // while its overlay is open, including for non-dismissible modals.
        if self.modal.is_none() {
            self.base.as_widget_mut().update(
                &mut state.children[0],
                event,
                layout,
                cursor,
                renderer,
                clipboard,
                shell,
                viewport,
            );
        }
    }

    fn draw(
        &self,
        state: &widget::Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.base.as_widget().draw(
            &state.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
    }

    fn overlay<'b>(
        &'b mut self,
        state: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        let Some(modal) = self.modal.as_mut() else {
            return self.base.as_widget_mut().overlay(
                &mut state.children[0],
                layout,
                renderer,
                viewport,
                translation,
            );
        };
        let mut undimmed = FindUndimmed::default();
        self.base
            .as_widget_mut()
            .operate(&mut state.children[0], layout, renderer, &mut undimmed);
        Some(overlay::Element::new(Box::new(Overlay {
            undimmed: undimmed.0.map(|bounds| bounds + translation),
            position: layout.position() + translation,
            content: modal,
            tree: &mut state.children[1],
            size: layout.bounds().size(),
            on_blur: self.on_blur.clone(),
            cover_window: self.cover_window,
            opaque: self.opaque,
        })))
    }

    fn mouse_interaction(
        &self,
        state: &widget::Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        if self.modal.is_some() {
            return mouse::Interaction::default();
        }
        self.base.as_widget().mouse_interaction(
            &state.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn operate(
        &mut self,
        state: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        // Iced operates the root before its overlay. Including the base here
        // would put hidden controls before the modal in Tab traversal.
        if self.modal.is_none() {
            self.base
                .as_widget_mut()
                .operate(&mut state.children[0], layout, renderer, operation);
        }
    }
}

struct Overlay<'a, 'b, Message, Theme, Renderer> {
    /// The base's [`UNDIMMED_ID`] container, in window coordinates.
    undimmed: Option<Rectangle>,
    position: Point,
    content: &'b mut Element<'a, Message, Theme, Renderer>,
    tree: &'b mut Tree,
    size: Size,
    on_blur: Option<Message>,
    cover_window: bool,
    opaque: bool,
}

impl<'a, 'b, Message, Theme, Renderer> overlay::Overlay<Message, Theme, Renderer>
    for Overlay<'a, 'b, Message, Theme, Renderer>
where
    Renderer: advanced::Renderer,
    Message: Clone,
{
    fn layout(&mut self, renderer: &Renderer, bounds: Size) -> layout::Node {
        if self.cover_window {
            let inner = Size::new(
                (bounds.width - 2.0 * WINDOW_MARGIN).max(0.0),
                (bounds.height - 2.0 * WINDOW_MARGIN).max(0.0),
            );
            let limits = layout::Limits::new(Size::ZERO, inner)
                .width(Length::Fill)
                .height(Length::Fill);
            let child = self
                .content
                .as_widget_mut()
                .layout(self.tree, renderer, &limits)
                .align(Alignment::Center, Alignment::Center, inner)
                .translate(Vector::new(WINDOW_MARGIN, WINDOW_MARGIN));
            return layout::Node::with_children(bounds, vec![child]);
        }

        let limits = layout::Limits::new(Size::ZERO, self.size)
            .width(Length::Fill)
            .height(Length::Fill);

        let child = self
            .content
            .as_widget_mut()
            .layout(self.tree, renderer, &limits)
            .align(Alignment::Center, Alignment::Center, limits.max());

        layout::Node::with_children(self.size, vec![child]).move_to(self.position)
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let content_bounds = layout.children().next().unwrap().bounds();

        if let Some(message) = self.on_blur.as_ref() {
            if let Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) = &event {
                if !cursor.is_over(content_bounds) {
                    shell.publish(message.clone());
                    shell.capture_event();
                    return;
                }
            }
        }

        self.content.as_widget_mut().update(
            self.tree,
            event,
            layout.children().next().unwrap(),
            cursor,
            renderer,
            clipboard,
            shell,
            &layout.bounds(),
        );

        // An opaque scrim answers every pointer event the modal left, so a
        // press outside it reaches nothing beneath.
        if self.opaque
            && !shell.is_event_captured()
            && matches!(event, Event::Mouse(_) | Event::Touch(_))
            && cursor.is_over(layout.bounds())
        {
            shell.capture_event();
        }

        // Give focused modal content first refusal (for example a text field).
        // Otherwise Escape dismisses a blur-enabled modal and never reaches
        // the shell behind a non-dismissible one.
        if !shell.is_event_captured()
            && matches!(
                event,
                Event::Keyboard(keyboard::Event::KeyPressed {
                    key: keyboard::Key::Named(key::Named::Escape),
                    repeat: false,
                    ..
                })
            )
        {
            if let Some(message) = &self.on_blur {
                shell.publish(message.clone());
            }
            shell.capture_event();
        }
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        for bounds in around(layout.bounds(), self.undimmed) {
            renderer.fill_quad(
                renderer::Quad {
                    bounds,
                    ..renderer::Quad::default()
                },
                Color {
                    a: 0.80,
                    ..Color::BLACK
                },
            );
        }

        self.content.as_widget().draw(
            self.tree,
            renderer,
            theme,
            style,
            layout.children().next().unwrap(),
            cursor,
            &layout.bounds(),
        );
    }

    fn operate(
        &mut self,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn widget::Operation,
    ) {
        self.content.as_widget_mut().operate(
            self.tree,
            layout.children().next().unwrap(),
            renderer,
            operation,
        );
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        let interaction = self.content.as_widget().mouse_interaction(
            self.tree,
            layout.children().next().unwrap(),
            cursor,
            &layout.bounds(),
            renderer,
        );
        // Claiming the pointer over the scrim keeps hover and clicks from
        // reaching the window's other layers through it.
        if self.opaque && interaction == mouse::Interaction::None && cursor.is_over(layout.bounds())
        {
            mouse::Interaction::Idle
        } else {
            interaction
        }
    }

    fn overlay<'c>(
        &'c mut self,
        layout: Layout<'c>,
        renderer: &Renderer,
    ) -> Option<overlay::Element<'c, Message, Theme, Renderer>> {
        self.content.as_widget_mut().overlay(
            self.tree,
            layout.children().next().unwrap(),
            renderer,
            &layout.bounds(),
            Vector::ZERO,
        )
    }
}

impl<'a, Message, Theme, Renderer> From<Modal<'a, Message, Theme, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Renderer: 'a + advanced::Renderer,
    Message: 'a + Clone,
    Theme: 'a,
{
    fn from(modal: Modal<'a, Message, Theme, Renderer>) -> Self {
        Element::new(modal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{font, theme::Theme, widget::action::Action};
    use iced::advanced::{renderer::Headless, widget::operation, widget::operation::focusable};
    use iced::widget::{column, container, text};
    use iced::Event;
    use iced_runtime::user_interface::{Cache, UserInterface};
    use std::sync::{Arc, Mutex};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Message {
        Background,
        Close,
        Copy,
        Focus(widget::Id),
    }

    fn renderer() -> crate::widget::Renderer {
        for bytes in font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        iced::futures::executor::block_on(<crate::widget::Renderer as Headless>::new(
            font::REGULAR,
            14.into(),
            Some("tiny-skia"),
        ))
        .unwrap()
    }

    fn modal(
        on_blur: Option<Message>,
    ) -> Element<'static, Message, Theme, crate::widget::Renderer> {
        Modal::new(
            container(column![Action::new(
                "background",
                text("Background"),
                Message::Focus
            )
            .on_press(Message::Background)])
            .width(Length::Fill)
            .height(Length::Fill),
            column![
                Action::new("close", text("Close"), Message::Focus).on_press(Message::Close),
                Action::new("copy", text("Copy"), Message::Focus).on_press(Message::Copy),
            ],
        )
        .on_blur(on_blur)
        .into()
    }

    fn operate<T: Send + 'static>(
        ui: &mut UserInterface<'_, Message, Theme, crate::widget::Renderer>,
        renderer: &crate::widget::Renderer,
        operation: impl widget::Operation<T> + 'static,
    ) -> Option<T> {
        // UserInterface::operate erases operation output to (). Keep a copy
        // so the test can inspect the real root-then-overlay traversal result.
        let result = Arc::new(Mutex::new(None));
        let output = Arc::clone(&result);
        let mut operation: Box<dyn widget::Operation<()>> =
            Box::new(operation::map(operation, move |value| {
                *output.lock().unwrap() = Some(value);
            }));
        loop {
            ui.operate(renderer, &mut operation::black_box(operation.as_mut()));
            match operation.finish() {
                operation::Outcome::None | operation::Outcome::Some(()) => break,
                operation::Outcome::Chain(next) => operation = next,
            }
        }
        drop(operation);
        Arc::try_unwrap(result).ok().unwrap().into_inner().unwrap()
    }

    fn escape() -> Event {
        let key = keyboard::Key::Named(key::Named::Escape);
        Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Code(key::Code::Escape),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
            repeat: false,
        })
    }

    fn enter() -> Event {
        let key = keyboard::Key::Named(key::Named::Enter);
        Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Code(key::Code::Enter),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
            repeat: false,
        })
    }

    /// The scrim covers the base except the undimmed container: a top bar
    /// across the base leaves exactly the area below it, and no container
    /// leaves the whole base.
    #[test]
    fn the_scrim_leaves_out_the_undimmed_container() {
        let base = Rectangle::new(Point::new(0.0, 0.0), Size::new(1440.0, 900.0));
        assert_eq!(around(base, None), vec![base]);
        let bar = Rectangle::new(Point::new(0.0, 0.0), Size::new(1440.0, 65.0));
        assert_eq!(
            around(base, Some(bar)),
            vec![Rectangle::new(
                Point::new(0.0, 65.0),
                Size::new(1440.0, 835.0)
            )]
        );
        // A hole inside leaves four pieces that add up to the rest.
        let hole = Rectangle::new(Point::new(100.0, 100.0), Size::new(200.0, 50.0));
        let pieces = around(base, Some(hole));
        assert_eq!(pieces.len(), 4);
        let area: f32 = pieces.iter().map(|r| r.width * r.height).sum();
        assert_eq!(area, 1440.0 * 900.0 - 200.0 * 50.0);
    }

    /// A modal over a base smaller than itself: by default the base's bounds
    /// clip it; `cover_window` lays it out against the window instead.
    #[test]
    fn cover_window_lays_the_modal_out_against_the_window() {
        use overlay::Overlay as _;
        let renderer = renderer();
        let window = Size::new(1024.0, 768.0);
        let base = Size::new(600.0, 400.0);
        for cover_window in [false, true] {
            let mut content: Element<'static, Message, Theme, crate::widget::Renderer> =
                container(text("Sheet"))
                    .width(Length::Fixed(900.0))
                    .height(Length::Fixed(700.0))
                    .into();
            let mut tree = Tree::new(&content);
            let mut overlay = Overlay {
                undimmed: None,
                position: Point::new(200.0, 300.0),
                content: &mut content,
                tree: &mut tree,
                size: base,
                on_blur: None,
                cover_window,
                opaque: false,
            };
            let node = overlay.layout(&renderer, window);
            let sheet = node.children()[0].bounds();
            if cover_window {
                assert_eq!(node.bounds(), Rectangle::with_size(window));
                assert_eq!(sheet.size(), Size::new(900.0, 700.0));
                assert_eq!(sheet.x, (window.width - 900.0) / 2.0);
                assert_eq!(sheet.y, (window.height - 700.0) / 2.0);
            } else {
                assert_eq!(node.bounds().size(), base);
                assert_eq!(sheet.size(), base, "the base clips the sheet");
            }
        }
    }

    /// An opaque backdrop takes a press outside the modal and claims the
    /// pointer there, so nothing drawn outside the base can be clicked
    /// through the scrim; without it the press is left for the window.
    #[test]
    fn opaque_backdrop_takes_presses_outside_the_modal() {
        use overlay::Overlay as _;
        let renderer = renderer();
        let window = Size::new(1024.0, 768.0);
        let corner = mouse::Cursor::Available(Point::new(5.0, 5.0));
        for opaque in [false, true] {
            let mut content: Element<'static, Message, Theme, crate::widget::Renderer> =
                container(text("Sheet"))
                    .width(Length::Fixed(200.0))
                    .height(Length::Fixed(100.0))
                    .into();
            let mut tree = Tree::new(&content);
            let mut overlay = Overlay {
                undimmed: None,
                position: Point::ORIGIN,
                content: &mut content,
                tree: &mut tree,
                size: window,
                on_blur: None,
                cover_window: true,
                opaque,
            };
            let node = overlay.layout(&renderer, window);
            let mut messages = Vec::new();
            let mut shell = Shell::new(&mut messages);
            overlay.update(
                &Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                Layout::new(&node),
                corner,
                &renderer,
                &mut advanced::clipboard::Null,
                &mut shell,
            );
            assert_eq!(shell.is_event_captured(), opaque);
            assert!(messages.is_empty(), "the scrim sends nothing");
            let claimed = overlay.mouse_interaction(Layout::new(&node), corner, &renderer)
                != mouse::Interaction::None;
            assert_eq!(claimed, opaque);
        }

        // Laid over its base only, the scrim leaves a press beside the base
        // (another pane) alone.
        let mut content: Element<'static, Message, Theme, crate::widget::Renderer> =
            container(text("Sheet")).into();
        let mut tree = Tree::new(&content);
        let mut overlay = Overlay {
            undimmed: None,
            position: Point::new(200.0, 300.0),
            content: &mut content,
            tree: &mut tree,
            size: Size::new(600.0, 400.0),
            on_blur: None,
            cover_window: false,
            opaque: true,
        };
        let node = overlay.layout(&renderer, window);
        let mut messages = Vec::new();
        let mut shell = Shell::new(&mut messages);
        overlay.update(
            &Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
            Layout::new(&node),
            corner,
            &renderer,
            &mut advanced::clipboard::Null,
            &mut shell,
        );
        assert!(!shell.is_event_captured());
    }

    /// A closed `optional` modal is its base: focus traversal and keyboard
    /// input reach it. Opening the modal confines both to the dialog, and
    /// closing it again finds the base's widget state (here, its focus)
    /// intact, because the base never moved in the tree.
    #[test]
    fn optional_modal_is_transparent_when_closed_and_keeps_base_state() {
        let mut renderer = renderer();
        let size = Size::new(400.0, 300.0);
        let page = |open: bool| -> Element<'static, Message, Theme, crate::widget::Renderer> {
            Modal::optional(
                container(column![Action::new(
                    "background",
                    text("Background"),
                    Message::Focus
                )
                .on_press(Message::Background)])
                .width(Length::Fill)
                .height(Length::Fill),
                open.then(|| {
                    column![Action::new("close", text("Close"), Message::Focus)
                        .on_press(Message::Close)]
                }),
            )
            .on_blur(Some(Message::Close))
            .into()
        };
        let press_enter = |ui: &mut UserInterface<'_, Message, Theme, crate::widget::Renderer>,
                           renderer: &mut crate::widget::Renderer| {
            // `Action` activates on press and re-arms on release.
            let key = keyboard::Key::Named(key::Named::Enter);
            let release = Event::Keyboard(keyboard::Event::KeyReleased {
                key: key.clone(),
                modified_key: key,
                physical_key: keyboard::key::Physical::Code(key::Code::Enter),
                location: keyboard::Location::Standard,
                modifiers: keyboard::Modifiers::empty(),
            });
            let mut messages = Vec::new();
            ui.update(
                &[enter(), release],
                mouse::Cursor::Unavailable,
                renderer,
                &mut iced::advanced::clipboard::Null,
                &mut messages,
            );
            messages
        };

        // Closed: the base is reachable and live.
        let mut ui = UserInterface::build(page(false), size, Cache::new(), &mut renderer);
        operate(&mut ui, &renderer, focusable::focus_next::<()>());
        assert_eq!(
            operate(&mut ui, &renderer, focusable::find_focused()),
            Some(widget::Id::new("background")),
        );
        assert_eq!(press_enter(&mut ui, &mut renderer), [Message::Background]);
        let cache = ui.into_cache();

        // Open: the base is inert and outside traversal.
        let mut ui = UserInterface::build(page(true), size, cache, &mut renderer);
        assert_eq!(operate(&mut ui, &renderer, focusable::find_focused()), None);
        assert!(press_enter(&mut ui, &mut renderer).is_empty());
        let cache = ui.into_cache();

        // Closed again: the base's focus survived the round trip.
        let mut ui = UserInterface::build(page(false), size, cache, &mut renderer);
        assert_eq!(
            operate(&mut ui, &renderer, focusable::find_focused()),
            Some(widget::Id::new("background")),
        );
        assert_eq!(press_enter(&mut ui, &mut renderer), [Message::Background]);
    }

    #[test]
    fn composed_modal_confines_focus_and_escape() {
        let mut renderer = renderer();
        for on_blur in [Some(Message::Close), None] {
            let mut ui = UserInterface::build(
                modal(on_blur.clone()),
                Size::new(400.0, 300.0),
                Cache::new(),
                &mut renderer,
            );
            operate(&mut ui, &renderer, focusable::focus_next::<()>());
            assert_eq!(
                operate(&mut ui, &renderer, focusable::find_focused()),
                Some(widget::Id::new("close")),
            );
            operate(
                &mut ui,
                &renderer,
                focusable::focus::<()>(widget::Id::new("background")),
            );
            assert_eq!(operate(&mut ui, &renderer, focusable::find_focused()), None,);
            let mut messages = Vec::new();
            ui.update(
                &[enter()],
                mouse::Cursor::Unavailable,
                &mut renderer,
                &mut iced::advanced::clipboard::Null,
                &mut messages,
            );
            assert!(messages.is_empty(), "hidden page must not activate");
            operate(&mut ui, &renderer, focusable::focus_next::<()>());
            assert_eq!(
                operate(&mut ui, &renderer, focusable::find_focused()),
                Some(widget::Id::new("close")),
            );
            operate(&mut ui, &renderer, focusable::focus_next::<()>());
            assert_eq!(
                operate(&mut ui, &renderer, focusable::find_focused()),
                Some(widget::Id::new("copy")),
            );
            operate(&mut ui, &renderer, focusable::focus_previous::<()>());
            assert_eq!(
                operate(&mut ui, &renderer, focusable::find_focused()),
                Some(widget::Id::new("close")),
            );

            let (_, statuses) = ui.update(
                &[escape()],
                mouse::Cursor::Unavailable,
                &mut renderer,
                &mut iced::advanced::clipboard::Null,
                &mut messages,
            );
            assert_eq!(statuses, [iced::event::Status::Captured]);
            assert_eq!(messages, on_blur.into_iter().collect::<Vec<_>>());
        }
    }
}
