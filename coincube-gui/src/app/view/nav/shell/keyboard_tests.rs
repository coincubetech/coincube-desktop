use super::*;
use crate::app::view::nav::split::ShellSplit;
use iced::advanced::{
    layout,
    renderer::Headless,
    widget::{operation, operation::focusable, operation::Focusable, Id, Operation, Tree},
    Layout,
};
use iced::{keyboard, mouse, Event, Rectangle, Size, Vector};

fn fixture_context() -> NavContext<'static> {
    static STATUS: ConnectionStatus = ConnectionStatus::Inactive;
    NavContext {
        has_vault: true,
        has_imported_bitcoin: false,
        has_p2p: false,
        network: ChainId::Bitcoin,
        p2p_test_coordinator: false,
        marketplace_flags: features::MarketplaceServerFlags::OFF,
        ai_access: false,
        cube_name: "Synthetic QA Cube",
        // Wallet names in the labels; the row IDs stay `…nav.Spark` and
        // `…nav.Vault`.
        spark_alias: Some("Daily spending"),
        vault_alias: Some("Family savings"),
        lightning_address: None,
        mark_seed: None,
        mark_style: Default::default(),
        theme_mode: coincube_ui::theme::palette::ThemeMode::Dark,
        connect_authenticated: false,
        connect_email: None,
        connect_stream_status: &STATUS,
        connect: Default::default(),
        btcb2_server_enabled: false,
        btcb2_already_claimed: false,
    }
}

/// The wallet rows read `Spark · ‹nickname›` and `Vault · ‹alias›`, fall back
/// to the plain wallet name when the name is unset or blank, and keep one
/// focus ID whatever the label. The Cube's own name differs from both
/// wallet names, so a swapped or misrouted label can't pass.
#[test]
fn wallet_rows_name_each_wallet_and_keep_their_ids() {
    use crate::app::view::shared::landing::capture;

    // The texts drawn inside the focus target `id`.
    fn row_text(inspection: &capture::Inspection, id: &'static str) -> Vec<String> {
        let (_, row) = inspection
            .focus
            .iter()
            .find(|(focus, _)| *focus == Id::new(id))
            .unwrap_or_else(|| panic!("no {} row", id));
        inspection
            .text
            .iter()
            .filter(|(_, bounds)| row.contains(bounds.center()))
            .map(|(value, _)| value.clone())
            .collect()
    }

    for (spark, vault, spark_label, vault_label) in [
        (
            Some("Daily spending"),
            Some("Family savings"),
            "Spark · Daily spending",
            "Vault · Family savings",
        ),
        (None, None, "Spark", "Vault"),
        (Some("   "), Some(""), "Spark", "Vault"),
        (
            Some(" Daily\nspending "),
            None,
            "Spark · Daily spending",
            "Vault",
        ),
        (
            None,
            Some("A very long Vault alias indeed"),
            "Spark",
            "Vault · A very long Vaul…",
        ),
    ] {
        let mut ctx = fixture_context();
        ctx.spark_alias = spark;
        ctx.vault_alias = vault;
        for menu in [
            Menu::Cube(CubeSubMenu::Overview),
            Menu::Spark(SparkSubMenu::Overview),
            Menu::Vault(VaultSubMenu::Overview),
        ] {
            let inspection = capture::inspect_wide_content(
                "sidebar-wallet-names",
                sidebar(&menu, &ctx, ShellState::default()),
                (1440, 900),
                "dark",
                coincube_ui::theme::Theme::dark(),
                FULL_WIDTH as u32,
            );
            assert_eq!(
                row_text(&inspection, "tenshu.shell.nav.Spark"),
                [spark_label],
                "{spark:?} on {menu:?}"
            );
            assert_eq!(
                row_text(&inspection, "tenshu.shell.nav.Vault"),
                [vault_label],
                "{vault:?} on {menu:?}"
            );
            assert!(!inspection.contains(&format!("· {}", ctx.cube_name)));
        }
    }
}

#[test]
fn activity_is_cube_scoped_even_without_a_wallet_backend() {
    let mut ctx = fixture_context();
    ctx.has_vault = false;
    ctx.network = ChainId::Testnet;
    assert_eq!(
        activity_route(&ctx),
        Some(Menu::Cube(CubeSubMenu::Activity))
    );

    ctx.network = ChainId::Regtest;
    assert_eq!(
        activity_route(&ctx),
        Some(Menu::Cube(CubeSubMenu::Activity))
    );

    ctx.network = ChainId::Bitcoin;
    assert_eq!(
        activity_route(&ctx),
        Some(Menu::Cube(CubeSubMenu::Activity))
    );
    ctx.has_imported_bitcoin = true;
    assert_eq!(
        activity_route(&ctx),
        Some(Menu::Cube(CubeSubMenu::Activity))
    );

    ctx.has_imported_bitcoin = false;
    ctx.network = ChainId::BitcoinBlake2b;
    assert_eq!(
        activity_route(&ctx),
        Some(Menu::Cube(CubeSubMenu::Activity))
    );
}

fn shell_tree<'a>(ctx: &NavContext<'a>, state: ShellState) -> Element<'a, Message> {
    let menu = Menu::Cube(CubeSubMenu::Overview);
    iced::widget::column![
        top_bar(ctx),
        ShellSplit::new(
            sidebar(&menu, ctx, state),
            container(text("Synthetic content")).into()
        ),
    ]
    .into()
}

fn shell_with_input<'a>(
    ctx: &NavContext<'a>,
    menu: &Menu,
    state: ShellState,
) -> Element<'a, Message> {
    iced::widget::column![
        top_bar(ctx),
        ShellSplit::new(
            sidebar(menu, ctx, state),
            container(
                iced::widget::text_input("Synthetic content input", "")
                    .id("content-input")
                    .on_input(Message::Clipboard)
                    .on_submit(Message::Reload),
            )
            .padding(24)
            .into(),
        ),
    ]
    .into()
}

#[derive(Default)]
struct FocusSnapshot {
    bounds: Vec<(Id, Rectangle)>,
    focused: Vec<Id>,
}

impl Operation for FocusSnapshot {
    fn traverse(&mut self, f: &mut dyn FnMut(&mut dyn Operation)) {
        f(self);
    }

    fn focusable(&mut self, id: Option<&Id>, bounds: Rectangle, state: &mut dyn Focusable) {
        if let Some(id) = id {
            self.bounds.push((id.clone(), bounds));
            if state.is_focused() {
                self.focused.push(id.clone());
            }
        }
    }
}

fn focus_snapshot(
    element: &mut Element<'_, Message>,
    tree: &mut Tree,
    node: &layout::Node,
    renderer: &iced::Renderer,
) -> FocusSnapshot {
    let mut snapshot = FocusSnapshot::default();
    element
        .as_widget_mut()
        .operate(tree, Layout::new(node), renderer, &mut snapshot);
    snapshot
}

/// The shared bar's right group: the eye, the account and connection chips,
/// then Settings, in both visual and Tab order.
#[test]
fn top_bar_right_group_is_eye_then_chips_then_settings() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    let ctx = fixture_context();
    let chrome = BalancePrivacyChrome {
        privacy: BalancePrivacy::Shown,
        busy: false,
        interactive: true,
    };
    let mut element = top_bar_with_privacy(&ctx, Some(chrome));
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, Size::new(1024.0, TOP_BAR_HEIGHT)),
    );
    let order = [BALANCE_PRIVACY_ID, CONNECTION_ID, TOP_BAR_SETTINGS_ID].map(Id::new);
    let bounds = focus_snapshot(&mut element, &mut tree, &node, &renderer).bounds;
    let at = |target: &Id| bounds.iter().find(|(id, _)| id == target).unwrap().1;
    let x = |target: &Id| at(target).x;
    // The eye is the shared 32px icon control; Settings is 32px tall with its label.
    assert_eq!((at(&order[0]).width, at(&order[0]).height), (32.0, 32.0));
    assert_eq!(at(&order[2]).height, 32.0);
    assert!(at(&order[2]).width > 32.0);
    // The Connect control is the design's 32px `.chip`: 30px inside its
    // 1px border.
    assert_eq!(at(&order[1]).height, 30.0);
    assert!(
        order.windows(2).all(|pair| x(&pair[0]) < x(&pair[1])),
        "right group order: {:?}",
        bounds
    );
    // Settings visibly reads "Settings" without hovering.
    let inspection = crate::app::view::shared::landing::capture::inspect_full_window(
        "top-bar-settings-label",
        top_bar_with_privacy(&ctx, Some(chrome)),
        (1024, 768),
        "dark",
        theme::Theme::dark(),
    );
    assert!(inspection.contains("Settings"));
    assert!(!inspection.contains("Preferences"));

    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus::<()>(order[0].clone()),
    );
    for next in &order[1..] {
        operate(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            focusable::focus_next::<()>(),
        );
        assert_eq!(
            focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
            vec![next.clone()]
        );
    }
}

#[derive(Default)]
struct MiddleEdgeSnapshot {
    viewport: Option<Rectangle>,
    content: Option<Rectangle>,
    first: Option<Rectangle>,
    last: Option<Rectangle>,
}

impl Operation for MiddleEdgeSnapshot {
    fn traverse(&mut self, f: &mut dyn FnMut(&mut dyn Operation)) {
        f(self);
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        content_bounds: Rectangle,
        _: Vector,
        _: &mut dyn operation::Scrollable,
    ) {
        if id == Some(&Id::new(MIDDLE_SCROLL_ID)) {
            self.viewport = Some(bounds);
            self.content = Some(content_bounds);
        }
    }

    fn focusable(&mut self, id: Option<&Id>, bounds: Rectangle, _: &mut dyn Focusable) {
        match id {
            Some(id) if id == &Id::new("tenshu.shell.nav.Spark") => self.first = Some(bounds),
            // The fixture's last middle row: Vault (no Liquid or Marketplace).
            Some(id) if id == &Id::new("tenshu.shell.nav.Vault") => self.last = Some(bounds),
            _ => {}
        }
    }
}

fn load_fonts() {
    for bytes in coincube_ui::font::load() {
        iced::advanced::graphics::text::font_system()
            .write()
            .unwrap()
            .load_font(bytes);
    }
}

fn operate<T: 'static>(
    element: &mut Element<'_, Message>,
    tree: &mut Tree,
    node: &layout::Node,
    renderer: &iced::Renderer,
    operation: impl Operation<T> + 'static,
) -> Option<T> {
    let mut operation: Box<dyn Operation<T>> = Box::new(operation);
    loop {
        element.as_widget_mut().operate(
            tree,
            Layout::new(node),
            renderer,
            &mut iced::advanced::widget::operation::black_box(operation.as_mut()),
        );
        match operation.finish() {
            iced::advanced::widget::operation::Outcome::None => return None,
            iced::advanced::widget::operation::Outcome::Some(result) => return Some(result),
            iced::advanced::widget::operation::Outcome::Chain(next) => operation = next,
        }
    }
}

fn send(
    element: &mut Element<'_, Message>,
    tree: &mut Tree,
    node: &layout::Node,
    renderer: &iced::Renderer,
    event: Event,
    cursor: mouse::Cursor,
    size: Size,
) -> Vec<Message> {
    test_send(element, tree, node, renderer, &event, cursor, size)
}

fn key(named: keyboard::key::Named, repeat: bool, pressed: bool) -> Event {
    let key = keyboard::Key::Named(named);
    let physical_key =
        keyboard::key::Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
    let location = keyboard::Location::Standard;
    let modifiers = keyboard::Modifiers::empty();
    if pressed {
        Event::Keyboard(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key,
            location,
            modifiers,
            text: None,
            repeat,
        })
    } else {
        Event::Keyboard(keyboard::Event::KeyReleased {
            key: key.clone(),
            modified_key: key,
            physical_key,
            location,
            modifiers,
        })
    }
}

#[test]
fn shell_actions_follow_visual_order_and_dispatch_keyboard_once() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    let ctx = fixture_context();
    let mut element = shell_tree(&ctx, ShellState::default());
    let mut tree = Tree::new(element.as_widget());
    let size = Size::new(1024.0, 768.0);
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    for expected in [
        LAUNCHER_RETURN_ID,
        CONNECTION_ID,
        TOP_BAR_SETTINGS_ID,
        CUBE_SWITCHER_ID,
    ] {
        operate(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            focusable::focus_next::<()>(),
        );
        assert_eq!(
            operate(
                &mut element,
                &mut tree,
                &node,
                &renderer,
                focusable::find_focused(),
            ),
            Some(Id::new(expected))
        );
    }
    assert!(matches!(
        send(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            key(keyboard::key::Named::Enter, false, true),
            mouse::Cursor::Unavailable,
            size
        )
        .as_slice(),
        [Message::ToggleCubeSwitcher]
    ));
    assert!(send(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        key(keyboard::key::Named::Enter, true, true),
        mouse::Cursor::Unavailable,
        size
    )
    .is_empty());
    send(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        key(keyboard::key::Named::Enter, false, false),
        mouse::Cursor::Unavailable,
        size,
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus_previous::<()>(),
    );
    assert_eq!(
        operate(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            focusable::find_focused()
        ),
        Some(Id::new(TOP_BAR_SETTINGS_ID))
    );
    for expected in [CONNECTION_ID] {
        operate(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            focusable::focus_previous::<()>(),
        );
        assert_eq!(
            operate(
                &mut element,
                &mut tree,
                &node,
                &renderer,
                focusable::find_focused()
            ),
            Some(Id::new(expected))
        );
    }
    assert!(matches!(
        send(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            key(keyboard::key::Named::Space, false, true),
            mouse::Cursor::Unavailable,
            size
        )
        .as_slice(),
        [Message::OpenConnectSignIn]
    ));
}

#[test]
fn signed_in_connect_control_opens_its_panel() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    let mut ctx = fixture_context();
    ctx.connect_authenticated = true;
    ctx.connect_email = Some("shell@example.invalid");
    let mut element = shell_tree(&ctx, ShellState::default());
    let mut tree = Tree::new(element.as_widget());
    let size = Size::new(1024.0, 768.0);
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    for _ in 0..2 {
        operate(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            focusable::focus_next::<()>(),
        );
    }
    assert_eq!(
        operate(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            focusable::find_focused(),
        ),
        Some(Id::new(CONNECTION_ID))
    );
    assert!(matches!(
        send(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            key(keyboard::key::Named::Enter, false, true),
            mouse::Cursor::Unavailable,
            size,
        )
        .as_slice(),
        [Message::ToggleConnectPanel]
    ));
}

/// The Connect control is the second control (after the brand) in every
/// state, under one id, and opens its panel while signed in.
#[test]
fn connection_chip_routes_to_cube_connections_in_every_state() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    static FAILED: ConnectionStatus = ConnectionStatus::RenewFailed;
    static CONNECTING: ConnectionStatus = ConnectionStatus::Connecting;
    static CONNECTED: ConnectionStatus = ConnectionStatus::Connected;
    static OFFLINE: ConnectionStatus = ConnectionStatus::Offline;
    static INACTIVE: ConnectionStatus = ConnectionStatus::Inactive;
    let size = Size::new(1024.0, 768.0);
    // Focus after the brand: the Connect control is the second shell control.
    let second_focus = |status: &'static ConnectionStatus, has_vault, has_imported_bitcoin| {
        let mut ctx = fixture_context();
        ctx.connect_authenticated = true;
        ctx.connect_email = Some("shell@example.invalid");
        ctx.connect_stream_status = status;
        ctx.has_vault = has_vault;
        ctx.has_imported_bitcoin = has_imported_bitcoin;
        let mut element = shell_tree(&ctx, ShellState::default());
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, size),
        );
        for _ in 0..2 {
            operate(
                &mut element,
                &mut tree,
                &node,
                &renderer,
                focusable::focus_next::<()>(),
            );
        }
        let focused = operate(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            focusable::find_focused(),
        );
        let sent = send(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            key(keyboard::key::Named::Enter, false, true),
            mouse::Cursor::Unavailable,
            size,
        );
        (focused, sent)
    };

    for status in [&FAILED, &CONNECTING, &CONNECTED, &OFFLINE, &INACTIVE] {
        for (has_vault, has_imported_bitcoin) in [(true, false), (false, true), (false, false)] {
            let (focused, sent) = second_focus(status, has_vault, has_imported_bitcoin);
            assert_eq!(focused, Some(Id::new(CONNECTION_ID)));
            assert!(
                matches!(sent.as_slice(), [Message::ToggleConnectPanel]),
                "{:?} vault={} imported={}: {:?}",
                status,
                has_vault,
                has_imported_bitcoin,
                sent
            );
        }
    }
}

/// Longer Connect labels fit beside the account and preferences controls at
/// the minimum desktop width, in both appearances.
#[test]
fn connection_chip_fits_the_shell_in_every_state() {
    use crate::app::view::shared::landing::capture;
    static STATES: [ConnectionStatus; 7] = [
        ConnectionStatus::Connected,
        ConnectionStatus::Connecting,
        ConnectionStatus::Reconnecting,
        ConnectionStatus::Renewing,
        ConnectionStatus::Offline,
        ConnectionStatus::RenewFailed,
        ConnectionStatus::Inactive,
    ];
    for (appearance, palette) in [
        ("dark", theme::Theme::dark()),
        ("light", theme::Theme::light()),
    ] {
        for (index, status) in STATES.iter().enumerate() {
            let mut ctx = fixture_context();
            ctx.connect_authenticated = true;
            ctx.connect_stream_status = status;
            for width in [1024, 1440] {
                let inspection = capture::inspect_full_window(
                    &format!("connect-badge-{index}"),
                    top_bar_with_privacy(
                        &ctx,
                        Some(BalancePrivacyChrome {
                            privacy: BalancePrivacy::Shown,
                            busy: false,
                            interactive: true,
                        }),
                    ),
                    (width, 768),
                    appearance,
                    palette,
                );
                assert!(inspection.contains("Connect"));
                let bounds = |id: &'static str| {
                    inspection
                        .focus
                        .iter()
                        .find(|(actual, _)| *actual == Id::new(id))
                        .unwrap()
                        .1
                };
                let connection = bounds(CONNECTION_ID);
                let settings = bounds(TOP_BAR_SETTINGS_ID);
                assert!(connection.x + connection.width <= settings.x);
                assert!(connection.height <= TOP_BAR_HEIGHT);
            }
        }
    }
}

/// The chip keeps one id, so a status change while it has focus keeps focus
/// on it.
#[test]
fn connection_chip_keeps_focus_across_a_status_change() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    static CONNECTING: ConnectionStatus = ConnectionStatus::Connecting;
    static CONNECTED: ConnectionStatus = ConnectionStatus::Connected;
    let size = Size::new(1024.0, 768.0);
    let mut ctx = fixture_context();
    ctx.connect_stream_status = &CONNECTING;
    let mut element = shell_tree(&ctx, ShellState::default());
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus::<()>(Id::new(CONNECTION_ID)),
    );

    ctx.connect_stream_status = &CONNECTED;
    let mut element = shell_tree(&ctx, ShellState::default());
    tree.diff(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![Id::new(CONNECTION_ID)]
    );
}

#[test]
fn shell_escape_prefers_review_then_switcher() {
    let all = ShellState {
        switcher_open: true,
        connect_open: false,
        lock_confirmation: true,
        backup_attention: None,
    };
    assert!(matches!(
        escape_intent(ShellState {
            connect_open: true,
            ..all
        }),
        Some(Message::CloseConnectPanel)
    ));
    assert!(matches!(escape_intent(all), Some(Message::CancelCubeLock)));
    assert!(matches!(
        escape_intent(ShellState {
            lock_confirmation: false,
            ..all
        }),
        Some(Message::ToggleCubeSwitcher)
    ));
    assert!(escape_intent(ShellState::default()).is_none());
}

#[test]
fn pointer_focus_transfers_across_production_shell_split_and_retained_route() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    let ctx = fixture_context();
    let mut menu = Menu::Cube(CubeSubMenu::Overview);
    let mut element = shell_with_input(&ctx, &menu, ShellState::default());
    let mut tree = Tree::new(element.as_widget());
    let size = Size::new(1024.0, 768.0);
    let mut node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus::<()>(Id::new("content-input")),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![Id::new("content-input")]
    );

    // Backup routes to a different panel while the fixture retains its content
    // input. It has no unrelated disclosure focus task to mask the pointer bug.
    let target = Id::new("tenshu.shell.nav.Backup & protection");
    let bounds = focus_snapshot(&mut element, &mut tree, &node, &renderer)
        .bounds
        .into_iter()
        .find(|(id, _)| id == &target)
        .unwrap()
        .1;
    let cursor = mouse::Cursor::Available(bounds.center());
    let focus_intents = send(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        cursor,
        size,
    );
    assert!(matches!(focus_intents.as_slice(), [Message::FocusAction(id)] if id == &target));

    // The production App arm returns this exact whole-tree focus operation.
    // Apply it after rebuilding, as the runtime does for a Task.
    element = shell_with_input(&ctx, &menu, ShellState::default());
    tree.diff(element.as_widget());
    node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus::<()>(target.clone()),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![target.clone()]
    );

    let route = send(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        cursor,
        size,
    );
    menu = Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Recovery));
    assert!(matches!(route.as_slice(), [Message::Menu(to)] if to == &menu));
    element = shell_with_input(&ctx, &menu, ShellState::default());
    tree.diff(element.as_widget());
    node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![target.clone()]
    );

    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus_next::<()>(),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![Id::new("tenshu.shell.nav.Spark")]
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus_previous::<()>(),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![target]
    );

    // Clicking the retained content input transfers focus in the reverse
    // direction; neither Enter nor later Tab can activate the old shell row.
    let input_bounds = focus_snapshot(&mut element, &mut tree, &node, &renderer)
        .bounds
        .into_iter()
        .find(|(id, _)| id == &Id::new("content-input"))
        .unwrap()
        .1;
    let input_cursor = mouse::Cursor::Available(input_bounds.center());
    send(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
        input_cursor,
        size,
    );
    send(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
        input_cursor,
        size,
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![Id::new("content-input")]
    );
    assert!(matches!(
        send(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            key(keyboard::key::Named::Enter, false, true),
            mouse::Cursor::Unavailable,
            size
        )
        .as_slice(),
        [Message::Reload]
    ));
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus_previous::<()>(),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer)
            .focused
            .len(),
        1
    );
}

#[test]
fn production_lock_review_rebuild_focuses_cancel_then_restores_lock_trigger() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    let ctx = fixture_context();
    let menu = Menu::Cube(CubeSubMenu::Overview);
    let mut state = ShellState {
        switcher_open: true,
        ..Default::default()
    };
    let mut element = shell_with_input(&ctx, &menu, state);
    let mut tree = Tree::new(element.as_widget());
    let size = Size::new(1024.0, 768.0);
    let mut node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus::<()>(Id::new(CUBE_LOCK_ID)),
    );
    assert!(matches!(
        send(
            &mut element,
            &mut tree,
            &node,
            &renderer,
            key(keyboard::key::Named::Enter, false, true),
            mouse::Cursor::Unavailable,
            size
        )
        .as_slice(),
        [Message::AskCubeLock]
    ));

    state.lock_confirmation = true;
    element = shell_with_input(&ctx, &menu, state);
    tree.diff(element.as_widget());
    node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus::<()>(Id::new(CUBE_LOCK_CANCEL_ID)),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![Id::new(CUBE_LOCK_CANCEL_ID)]
    );
    assert!(matches!(
        escape_intent(state),
        Some(Message::CancelCubeLock)
    ));

    state.lock_confirmation = false;
    element = shell_with_input(&ctx, &menu, state);
    tree.diff(element.as_widget());
    node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus::<()>(Id::new(CUBE_LOCK_ID)),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![Id::new(CUBE_LOCK_ID)]
    );
    assert!(matches!(
        escape_intent(state),
        Some(Message::ToggleCubeSwitcher)
    ));
    state.switcher_open = false;
    element = shell_with_input(&ctx, &menu, state);
    tree.diff(element.as_widget());
    node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, size),
    );
    operate(
        &mut element,
        &mut tree,
        &node,
        &renderer,
        focusable::focus::<()>(Id::new(CUBE_SWITCHER_ID)),
    );
    assert_eq!(
        focus_snapshot(&mut element, &mut tree, &node, &renderer).focused,
        vec![Id::new(CUBE_SWITCHER_ID)]
    );
    assert!(escape_intent(state).is_none());
}

#[test]
fn middle_scroll_reserves_full_outer_ring_at_both_content_edges() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    let ctx = fixture_context();
    for (width, height) in [(1024.0, 768.0), (1440.0, 900.0)] {
        let mut element = shell_tree(&ctx, ShellState::default());
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, Size::new(width, height)),
        );
        let mut edges = MiddleEdgeSnapshot::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut edges);
        let viewport = edges.viewport.expect("production middle scroll viewport");
        let content = edges.content.expect("production middle scroll content");
        let first = edges.first.expect("first enabled middle action");
        let last = edges.last.expect("last enabled middle action");
        assert!(
            first.y - viewport.y >= 4.0,
            "first ring clips at {width}x{height}",
            width = width,
            height = height
        );
        assert!(
            content.y + content.height - last.y - last.height >= 4.0,
            "last ring clips at maximum scroll for {width}x{height}",
            width = width,
            height = height
        );
        for action in [first, last] {
            assert!(
                action.x - viewport.x >= 4.0
                    && viewport.x + viewport.width - action.x - action.width >= 4.0,
                "middle action's horizontal ring clips at {width}x{height}",
                width = width,
                height = height
            );
        }
    }
}

#[tokio::test]
async fn focused_shell_capture_uses_production_compact_and_full_split() {
    load_fonts();
    for (mode, theme) in [
        (
            coincube_ui::theme::palette::ThemeMode::Dark,
            theme::Theme::dark(),
        ),
        (
            coincube_ui::theme::palette::ThemeMode::Light,
            theme::Theme::light(),
        ),
    ] {
        for (width, height) in [(1024, 768), (1440, 900)] {
            let mut ctx = fixture_context();
            ctx.theme_mode = mode;
            let review = ShellState {
                switcher_open: true,
                lock_confirmation: true,
                ..ShellState::default()
            };
            for (case, state, target) in [
                ("launcher-return", ShellState::default(), LAUNCHER_RETURN_ID),
                ("switcher", ShellState::default(), CUBE_SWITCHER_ID),
                ("settings", ShellState::default(), TOP_BAR_SETTINGS_ID),
                ("lock-cancel", review, CUBE_LOCK_CANCEL_ID),
                ("lock-confirm", review, "tenshu.cube.lock.confirm"),
            ] {
                let mut element = shell_tree(&ctx, state);
                let mut renderer = <iced::Renderer as Headless>::new(
                    coincube_ui::font::REGULAR,
                    iced::Pixels(14.0),
                    Some("tiny-skia"),
                )
                .await
                .unwrap();
                let mut tree = Tree::new(element.as_widget());
                let size = Size::new(width as f32, height as f32);
                let node = element.as_widget_mut().layout(
                    &mut tree,
                    &renderer,
                    &layout::Limits::new(Size::ZERO, size),
                );
                // Arrive as a keyboard user does: only keyboard navigation
                // paints the ring (`coincube_ui::widget::action`).
                send(
                    &mut element,
                    &mut tree,
                    &node,
                    &renderer,
                    key(keyboard::key::Named::Tab, false, true),
                    mouse::Cursor::Unavailable,
                    size,
                );
                operate(
                    &mut element,
                    &mut tree,
                    &node,
                    &renderer,
                    focusable::focus::<()>(Id::new(target)),
                );
                let focused = focus_snapshot(&mut element, &mut tree, &node, &renderer);
                assert_eq!(focused.focused, vec![Id::new(target)]);
                let control = focused
                    .bounds
                    .iter()
                    .find(|(id, _)| id == &Id::new(target))
                    .unwrap()
                    .1;
                assert!(
                    control.y >= 4.0,
                    "{case} top focus ring clips at {width}x{height} {mode:?}",
                    case = case,
                    width = width,
                    height = height,
                    mode = mode
                );
                let expected_sidebar = if width == 1024 {
                    COMPACT_WIDTH
                } else {
                    FULL_WIDTH
                };
                assert_eq!(
                    node.children()[1].children()[0].bounds().width,
                    expected_sidebar
                );
                let redraw = Event::Window(iced::window::Event::RedrawRequested(
                    std::time::Instant::now(),
                ));
                assert!(send(
                    &mut element,
                    &mut tree,
                    &node,
                    &renderer,
                    redraw,
                    mouse::Cursor::Unavailable,
                    size
                )
                .is_empty());
                test_draw(&mut element, &mut tree, &node, &mut renderer, &theme, size);
                let pixels = renderer.screenshot(
                    Size::new(width, height),
                    1.0,
                    theme.colors.shell.background,
                );
                let x = (control.x + control.width / 2.0) as u32;
                let y = (control.y - 3.0) as u32;
                let i = ((y * width + x) * 4) as usize;
                let actual = [pixels[i], pixels[i + 1], pixels[i + 2]];
                let focus = theme.colors.shell.focus;
                let expected =
                    [focus.r, focus.g, focus.b].map(|component| (component * 255.0) as u8);
                assert!(
                    actual
                        .iter()
                        .zip(expected)
                        .all(|(actual, expected)| actual.abs_diff(expected) <= 2),
                    "focus ring clipped or wrong color for {case} at {width}x{height} {mode:?}: {actual:?} != {expected:?}",
                    case = case,
                    width = width,
                    height = height,
                    mode = mode,
                    actual = actual,
                    expected = expected
                );
                if let Ok(directory) = std::env::var("SHELL_KEYBOARD_PREVIEW_DIR") {
                    std::fs::create_dir_all(&directory).unwrap();
                    image::save_buffer(
                        std::path::Path::new(&directory).join(format!(
                            "tenshu-keyboard-focus-{case}-{mode:?}-{width}x{height}.png"
                        )),
                        &pixels,
                        width,
                        height,
                        image::ColorType::Rgba8,
                    )
                    .unwrap();
                }
            }
        }
    }
}

#[tokio::test]
async fn selected_successor_does_not_paint_over_focused_nav_ring() {
    load_fonts();
    for (mode, theme) in [
        (
            coincube_ui::theme::palette::ThemeMode::Dark,
            theme::Theme::dark(),
        ),
        (
            coincube_ui::theme::palette::ThemeMode::Light,
            theme::Theme::light(),
        ),
    ] {
        for (width, height) in [(1024, 768), (1440, 900)] {
            let mut ctx = fixture_context();
            ctx.theme_mode = mode;
            for (case, menu, focused_id) in [
                (
                    "backup-after-activity",
                    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Recovery)),
                    "tenshu.shell.nav.Activity",
                ),
                (
                    "vault-after-spark",
                    Menu::Vault(VaultSubMenu::Overview),
                    "tenshu.shell.nav.Spark",
                ),
            ] {
                let mut element = shell_with_input(&ctx, &menu, ShellState::default());
                let mut renderer = <iced::Renderer as Headless>::new(
                    coincube_ui::font::REGULAR,
                    iced::Pixels(14.0),
                    Some("tiny-skia"),
                )
                .await
                .unwrap();
                let mut tree = Tree::new(element.as_widget());
                let size = Size::new(width as f32, height as f32);
                let node = element.as_widget_mut().layout(
                    &mut tree,
                    &renderer,
                    &layout::Limits::new(Size::ZERO, size),
                );
                // Arrive as a keyboard user does: only keyboard navigation
                // paints the ring (`coincube_ui::widget::action`).
                send(
                    &mut element,
                    &mut tree,
                    &node,
                    &renderer,
                    key(keyboard::key::Named::Tab, false, true),
                    mouse::Cursor::Unavailable,
                    size,
                );
                operate(
                    &mut element,
                    &mut tree,
                    &node,
                    &renderer,
                    focusable::focus::<()>(Id::new(focused_id)),
                );
                let snapshot = focus_snapshot(&mut element, &mut tree, &node, &renderer);
                assert_eq!(snapshot.focused, vec![Id::new(focused_id)]);
                let control = snapshot
                    .bounds
                    .iter()
                    .find(|(id, _)| id == &Id::new(focused_id))
                    .unwrap()
                    .1;
                let redraw = Event::Window(iced::window::Event::RedrawRequested(
                    std::time::Instant::now(),
                ));
                assert!(send(
                    &mut element,
                    &mut tree,
                    &node,
                    &renderer,
                    redraw,
                    mouse::Cursor::Unavailable,
                    size
                )
                .is_empty());
                test_draw(&mut element, &mut tree, &node, &mut renderer, &theme, size);
                let pixels = renderer.screenshot(
                    Size::new(width, height),
                    1.0,
                    theme.colors.shell.background,
                );
                let focus = theme.colors.shell.focus;
                let expected =
                    [focus.r, focus.g, focus.b].map(|component| (component * 255.0) as u8);
                let center_x = (control.x + control.width / 2.0) as u32;
                let center_y = (control.y + control.height / 2.0) as u32;
                let samples = [
                    ("top", center_x, (control.y - 3.0) as u32),
                    (
                        "bottom",
                        center_x,
                        (control.y + control.height + 3.0) as u32,
                    ),
                    ("left", (control.x - 3.0) as u32, center_y),
                    ("right", (control.x + control.width + 3.0) as u32, center_y),
                ];
                for (edge, x, y) in samples {
                    let i = ((y * width + x) * 4) as usize;
                    let actual = [pixels[i], pixels[i + 1], pixels[i + 2]];
                    assert!(
                        actual
                            .iter()
                            .zip(expected)
                            .all(|(actual, expected)| actual.abs_diff(expected) <= 2),
                        "{case} {mode:?} {width}x{height} focused {edge} ring was covered: {actual:?} != {expected:?}",
                        case = case,
                        mode = mode,
                        width = width,
                        height = height,
                        edge = edge,
                        actual = actual,
                        expected = expected
                    );
                }
                if let Ok(directory) = std::env::var("SHELL_KEYBOARD_PREVIEW_DIR") {
                    std::fs::create_dir_all(&directory).unwrap();
                    image::save_buffer(
                        std::path::Path::new(&directory).join(format!(
                            "tenshu-keyboard-adjacent-{case}-{mode:?}-{width}x{height}.png"
                        )),
                        &pixels,
                        width,
                        height,
                        image::ColorType::Rgba8,
                    )
                    .unwrap();
                }
            }
        }
    }
}

/// Focusable rows of the production sidebar on `menu`.
fn sidebar_targets(ctx: &NavContext<'_>, menu: &Menu) -> usize {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    let mut element = sidebar(menu, ctx, ShellState::default());
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(Size::ZERO, Size::new(320.0, 4000.0)),
    );
    focus_snapshot(&mut element, &mut tree, &node, &renderer)
        .bounds
        .len()
}

#[test]
fn wallets_have_no_sidebar_sub_menus() {
    // The canvas sidebar lists each wallet once; Send, Receive and history
    // live on the wallet's own page. Only Marketplace keeps children.
    let ctx = fixture_context();
    let baseline = sidebar_targets(&ctx, &Menu::Cube(CubeSubMenu::Overview));
    // No Vault Tools group either: those tools are links on the Vault page.
    let all_ids = {
        load_fonts();
        let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            14.into(),
            Some("tiny-skia"),
        ))
        .unwrap();
        let menu = Menu::Vault(VaultSubMenu::Overview);
        let mut element = sidebar(&menu, &ctx, ShellState::default());
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, Size::new(320.0, 4000.0)),
        );
        focus_snapshot(&mut element, &mut tree, &node, &renderer).bounds
    };
    assert!(
        !all_ids
            .iter()
            .any(|(id, _)| *id == Id::new("tenshu.shell.nav.Tools")),
        "the sidebar still offers Vault Tools"
    );
    for menu in [
        Menu::Spark(SparkSubMenu::Overview),
        Menu::Spark(SparkSubMenu::Send),
        Menu::Spark(SparkSubMenu::Receive),
        Menu::Spark(SparkSubMenu::Transactions(None)),
        Menu::Vault(VaultSubMenu::Overview),
        Menu::Vault(VaultSubMenu::Send),
        Menu::Vault(VaultSubMenu::Receive),
        Menu::Vault(VaultSubMenu::Transactions(None)),
    ] {
        assert_eq!(
            sidebar_targets(&ctx, &menu),
            baseline,
            "{:?} grew the sidebar",
            menu
        );
    }
}

#[test]
fn switcher_menu_covers_the_nav_without_moving_it_and_keeps_tab_order() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    let ctx = fixture_context();
    let size = Size::new(1024.0, 768.0);
    let mount = |state: ShellState| {
        let mut element = shell_tree(&ctx, state);
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &layout::Limits::new(Size::ZERO, size),
        );
        (element, tree, node)
    };
    let (mut closed, mut closed_tree, closed_node) = mount(ShellState::default());
    let shut = focus_snapshot(&mut closed, &mut closed_tree, &closed_node, &renderer);
    let (mut open, mut open_tree, open_node) = mount(ShellState {
        switcher_open: true,
        ..ShellState::default()
    });
    let shown = focus_snapshot(&mut open, &mut open_tree, &open_node, &renderer);

    for (id, bounds) in &shut.bounds {
        let moved = shown
            .bounds
            .iter()
            .find(|(other, _)| other == id)
            .map(|(_, b)| *b);
        assert_eq!(moved, Some(*bounds), "{:?} moved when the menu opened", id);
    }
    let switcher = bounds_of(&shown.bounds, CUBE_SWITCHER_ID);
    let all_cubes = bounds_of(&shown.bounds, "tenshu.launcher.all-cubes");
    let overview = bounds_of(&shown.bounds, "tenshu.shell.nav.Overview");
    assert!(all_cubes.y >= switcher.y + switcher.height);
    assert!(
        all_cubes.intersects(&overview),
        "the menu lies over the first rows: {:?} {:?}",
        all_cubes,
        overview
    );

    // Tab still goes from the switcher into the menu.
    operate(
        &mut open,
        &mut open_tree,
        &open_node,
        &renderer,
        focusable::focus::<()>(Id::new(CUBE_SWITCHER_ID)),
    );
    operate(
        &mut open,
        &mut open_tree,
        &open_node,
        &renderer,
        focusable::focus_next::<()>(),
    );
    assert_eq!(
        operate(
            &mut open,
            &mut open_tree,
            &open_node,
            &renderer,
            focusable::find_focused(),
        ),
        Some(Id::new("tenshu.launcher.all-cubes"))
    );
}

fn bounds_of(bounds: &[(Id, Rectangle)], id: &'static str) -> Rectangle {
    bounds
        .iter()
        .find_map(|(other, b)| (*other == Id::new(id)).then_some(*b))
        .unwrap_or_else(|| panic!("{} has no focus target", id))
}

/// The Connect panel in every state the design table names, with its exact
/// labels. With `R06A_CAPTURE_DIR` set the captures are saved for review.
#[test]
fn connect_panel_says_what_the_state_table_says() {
    use crate::app::view::shared::landing::capture;
    use crate::app::{SignedOutBy, VaultAlert, VaultStall};
    static CONNECTED: ConnectionStatus = ConnectionStatus::Connected;
    static OFFLINE: ConnectionStatus = ConnectionStatus::Offline;
    static RECONNECTING: ConnectionStatus = ConnectionStatus::Reconnecting;
    static RENEWING: ConnectionStatus = ConnectionStatus::Renewing;
    static FAILED: ConnectionStatus = ConnectionStatus::RenewFailed;
    static INACTIVE: ConnectionStatus = ConnectionStatus::Inactive;
    let offline_vault = VaultAlert {
        stall: VaultStall::Offline,
        via_connect: true,
        needs_sign_in: false,
        last_synced: Some("14:02".into()),
        block: 974_600,
    };
    let signed_out_vault = VaultAlert {
        stall: VaultStall::NotUpdating,
        via_connect: true,
        needs_sign_in: true,
        last_synced: Some("09:14".into()),
        block: 974_571,
    };
    struct Case<'a> {
        name: &'static str,
        signed_in: bool,
        status: &'static ConnectionStatus,
        signed_out_by: Option<SignedOutBy>,
        vault: Option<&'a VaultAlert>,
        says: &'static [&'static str],
        never: &'static [&'static str],
    }
    let cases = [
        Case {
            name: "healthy",
            signed_in: true,
            status: &CONNECTED,
            signed_out_by: None,
            vault: None,
            says: &[
                "Signed in to COINCUBE | Connect",
                "Live updates on this computer",
                "On",
                "Connect account",
            ],
            never: &["Vault", "Try again", "Connections settings", "Sign out"],
        },
        Case {
            name: "offline",
            signed_in: true,
            status: &OFFLINE,
            signed_out_by: None,
            vault: Some(&offline_vault),
            says: &[
                "Offline",
                "No internet connection.",
                "Family savings",
                "The balance shown is from 14:02.",
                "Connect account",
            ],
            never: &["Try again", "Connections settings", "Sign out"],
        },
        Case {
            name: "unreachable",
            signed_in: true,
            status: &RECONNECTING,
            signed_out_by: None,
            vault: None,
            says: &[
                "Reconnecting…",
                "COINCUBE Desktop can’t reach Connect right now",
                "Connect account",
            ],
            never: &[
                "Try again",
                "registration",
                "Connections settings",
                "Sign out",
            ],
        },
        Case {
            name: "renewing",
            signed_in: true,
            status: &RENEWING,
            signed_out_by: None,
            vault: None,
            says: &["Reconnecting…", "Nothing to do.", "Connect account"],
            never: &["Try again", "Device ID", "Connections settings", "Sign out"],
        },
        Case {
            name: "failed",
            signed_in: true,
            status: &FAILED,
            signed_out_by: None,
            vault: None,
            says: &[
                "Offline",
                "Couldn’t reconnect this computer",
                "Try again",
                "Connect account",
            ],
            never: &["Paused", "Re-register", "Connections settings", "Sign out"],
        },
        Case {
            name: "signed-out-by-connect",
            signed_in: false,
            status: &INACTIVE,
            signed_out_by: Some(SignedOutBy::ComputerRemoved),
            vault: Some(&signed_out_vault),
            says: &[
                "Signed out of COINCUBE | Connect",
                "This computer was removed from your Connect account",
                "Sign in",
                "Not now",
                "Not updating",
                "which needs you signed in",
            ],
            never: &["unlocked", "Connections settings", "Sign out"],
        },
    ];
    for case in &cases {
        for (appearance, palette) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            let mut ctx = fixture_context();
            ctx.connect_authenticated = case.signed_in;
            ctx.connect_email = case.signed_in.then_some("alex@example.test");
            ctx.connect_stream_status = case.status;
            ctx.connect.signed_out_by = case.signed_out_by;
            ctx.connect.vault_alert = case.vault;
            let bar = capture::inspect_filled(
                &format!("connect-control-{}", case.name),
                top_bar_with_privacy(&ctx, None),
                (1024, 65),
                appearance,
                palette,
                (1024, 65),
            );
            assert!(bar.contains("Connect"), "{}", case.name);
            let panel = capture::inspect_full_window(
                &format!("connect-panel-{}", case.name),
                container(connect_panel(&ctx)).padding(16).into(),
                (392, 460),
                appearance,
                palette,
            );
            for label in case.says {
                assert!(panel.contains(label), "{}: {}", case.name, label);
            }
            for label in case.never {
                assert!(!panel.contains(label), "{}: {}", case.name, label);
            }
        }
    }
}

/// A signed-in Bitcoin Blake2b Cube runs live updates as a Bitcoin Cube does,
/// so its Connect control and panel show the account and the live-updates
/// row, as a Bitcoin Cube's do.
#[test]
fn a_blake2b_connect_panel_shows_the_account_and_live_updates() {
    use crate::app::view::shared::landing::capture;
    use crate::app::{VaultAlert, VaultStall};
    let offline_vault = VaultAlert {
        stall: VaultStall::Offline,
        via_connect: true,
        needs_sign_in: false,
        last_synced: Some("14:02".into()),
        block: 974_600,
    };
    // A Bitcoin Blake2b Cube runs the signer pipeline as a Bitcoin Cube does,
    // so its Connect panel reads the same.
    for (name, chain, vault, says) in [
        (
            "blake2b",
            ChainId::BitcoinBlake2bTestnet4,
            None,
            &[
                "Signed in to COINCUBE | Connect",
                "alex@example.test",
                "Connect account",
                "Live updates on this computer",
            ][..],
        ),
        (
            "blake2b-vault-offline",
            ChainId::BitcoinBlake2bTestnet4,
            Some(&offline_vault),
            &[
                "alex@example.test",
                "Family savings",
                "The balance shown is from 14:02.",
            ][..],
        ),
        (
            "bitcoin",
            ChainId::Bitcoin,
            None,
            &[
                "alex@example.test",
                "Live updates on this computer",
                "Connecting…",
            ][..],
        ),
    ] {
        let mut ctx = fixture_context();
        ctx.network = chain;
        ctx.connect_authenticated = true;
        ctx.connect_email = Some("alex@example.test");
        ctx.connect.vault_alert = vault;
        let bar = capture::inspect_filled(
            &format!("connect-control-{}", name),
            top_bar_with_privacy(&ctx, None),
            (1024, 65),
            "dark",
            theme::Theme::dark(),
            (1024, 65),
        );
        assert!(bar.contains("alex@example.test"), "{}", name);
        let panel = capture::inspect_full_window(
            &format!("connect-panel-{}", name),
            container(connect_panel(&ctx)).padding(16).into(),
            (392, 460),
            "dark",
            theme::Theme::dark(),
        );
        for label in says {
            assert!(panel.contains(label), "{}: {}", name, label);
        }
    }
}

/// V3 V1, "the quiet rule": the rule under the top bar and the line beside the
/// sidebar are `shell.rule` (ink at 10%), and the sidebar has no rule of its
/// own under the Cube switcher or above Settings.
#[tokio::test]
async fn region_dividers_are_the_quiet_rule_and_the_sidebar_has_no_inner_rules() {
    use super::capture_tests::assert_quiet_rule;
    load_fonts();
    for (mode, theme) in [
        (
            coincube_ui::theme::palette::ThemeMode::Dark,
            theme::Theme::dark(),
        ),
        (
            coincube_ui::theme::palette::ThemeMode::Light,
            theme::Theme::light(),
        ),
    ] {
        for (width, height) in [(1024u32, 768u32), (1440, 900)] {
            let mut ctx = fixture_context();
            ctx.theme_mode = mode;
            let mut element = shell_tree(&ctx, ShellState::default());
            let mut renderer = <iced::Renderer as Headless>::new(
                coincube_ui::font::REGULAR,
                iced::Pixels(14.0),
                Some("tiny-skia"),
            )
            .await
            .unwrap();
            let mut tree = Tree::new(element.as_widget());
            let size = Size::new(width as f32, height as f32);
            let node = element.as_widget_mut().layout(
                &mut tree,
                &renderer,
                &layout::Limits::new(Size::ZERO, size),
            );
            let targets = focus_snapshot(&mut element, &mut tree, &node, &renderer);
            test_draw(&mut element, &mut tree, &node, &mut renderer, &theme, size);
            let pixels =
                renderer.screenshot(Size::new(width, height), 1.0, theme.colors.shell.background);
            let at = |x: u32, y: u32| {
                let i = ((y * width + x) * 4) as usize;
                [pixels[i], pixels[i + 1], pixels[i + 2]]
            };
            let case = format!("{:?} {}x{}", mode, width, height);

            // Under the top bar: its column is the bar, then the rule, which
            // paints over the bar's rail fill as a CSS border does. Both sit
            // in the container a dialog's scrim leaves undimmed (S1).
            let bar = &node.children()[0].children()[0];
            let top_rule = bar.children()[1].bounds();
            assert_eq!(top_rule.height, 1.0, "{}", case);
            for x in [width / 2, width - 8] {
                assert_quiet_rule(
                    &pixels,
                    width,
                    (x, top_rule.y as u32),
                    &theme,
                    theme.colors.shell.rail,
                    &format!("top bar rule, {}", case),
                );
            }

            // Beside the sidebar: the rail's last column, full height, over
            // the rail's own fill.
            // Child nodes are placed relative to their parent.
            let split = &node.children()[1];
            let sidebar = split.children()[0].bounds() + Vector::new(0.0, split.bounds().y);
            let edge = (sidebar.x + sidebar.width) as u32 - 1;
            for y in [
                sidebar.y as u32 + 1,
                (sidebar.y + sidebar.height / 2.0) as u32,
                height - 2,
            ] {
                assert_quiet_rule(
                    &pixels,
                    width,
                    (edge, y),
                    &theme,
                    theme.colors.shell.rail,
                    &format!("sidebar rule, {}", case),
                );
            }
            // The rail itself has no outline: its first column is rail.
            let rail = theme.colors.shell.rail;
            let rail = [rail.r, rail.g, rail.b].map(|c| (c * 255.0).round() as u8);
            let is_rail = |pixel: [u8; 3]| {
                pixel
                    .iter()
                    .zip(rail)
                    .all(|(actual, expected)| actual.abs_diff(expected) <= 2)
            };
            let left_edge = at(0, (sidebar.y + sidebar.height / 2.0) as u32);
            assert!(
                is_rail(left_edge),
                "rail outline at x=0, {}: {:?}",
                case,
                left_edge
            );

            assert_sidebar_has_no_inner_rules(&targets.bounds, sidebar, &at, &is_rail, &case);
        }
    }
}

fn assert_sidebar_has_no_inner_rules(
    bounds: &[(Id, Rectangle)],
    sidebar: Rectangle,
    at: &impl Fn(u32, u32) -> [u8; 3],
    is_rail: &impl Fn([u8; 3]) -> bool,
    case: &str,
) {
    // No rule inside the sidebar: nothing but rail between the Cube
    // switcher and Overview, or between the last wallet row and the
    // sidebar foot, down the rail's middle. Nothing is hovered or focused,
    // so the rows themselves draw no fill there.
    let switcher = bounds_of(bounds, CUBE_SWITCHER_ID);
    let overview = bounds_of(bounds, "tenshu.shell.nav.Overview");
    let last_wallet = bounds_of(bounds, "tenshu.shell.nav.Vault");
    let x = (sidebar.x + sidebar.width / 2.0) as u32;
    for (gap, from, to) in [
        (
            "under the Cube switcher",
            switcher.y + switcher.height,
            overview.y,
        ),
        (
            "below the last wallet row",
            last_wallet.y + last_wallet.height,
            sidebar.y + sidebar.height - 1.0,
        ),
    ] {
        assert!(from < to, "{}: no gap to check, {}", gap, case);
        for y in from.ceil() as u32..to.floor() as u32 {
            assert!(
                is_rail(at(x, y)),
                "a rule {} at y={}, {}: {:?}",
                gap,
                y,
                case,
                at(x, y)
            );
        }
    }
}

/// W6, `.cubeidt.cid1`: the switcher is the ring mark and the Cube's name on
/// one line, with no network under it, at both sidebar widths, in both
/// themes, on mainnet and on a test network (whose tag names it, S1). A long
/// name ends in an ellipsis before the chevron instead of wrapping, and the
/// wider sidebar keeps more of it. Checked on the drawn pixels: nothing is
/// drawn between the name and the chevron, or under the name's line.
#[test]
fn switcher_is_the_mark_and_name_on_one_line_at_both_widths() {
    let long = "A very long Cube name that keeps going to test wrapping behaviour";
    let mut kept = Vec::new();
    for chain in [ChainId::Bitcoin, ChainId::Testnet4] {
        for width in [FULL_WIDTH, COMPACT_WIDTH] {
            for (mode, theme) in [
                (
                    coincube_ui::theme::palette::ThemeMode::Dark,
                    theme::Theme::dark(),
                ),
                (
                    coincube_ui::theme::palette::ThemeMode::Light,
                    theme::Theme::light(),
                ),
            ] {
                for cube_name in [long, "Everyday"] {
                    assert_switcher_scenario(chain, width, mode, theme, cube_name, long, &mut kept);
                }
            }
        }
    }
    let at = |w: f32| {
        kept.iter()
            .filter(|(width, _)| *width == w)
            .map(|(_, count)| *count)
            .max()
            .unwrap()
    };
    assert!(at(FULL_WIDTH) > at(COMPACT_WIDTH), "{:?}", kept);
}

fn assert_switcher_scenario(
    chain: ChainId,
    width: f32,
    mode: theme::palette::ThemeMode,
    theme: theme::Theme,
    cube_name: &'static str,
    long: &str,
    kept: &mut Vec<(f32, usize)>,
) {
    use crate::app::view::shared::landing::capture;
    let mut ctx = fixture_context();
    ctx.network = chain;
    ctx.theme_mode = mode;
    ctx.cube_name = cube_name;
    let view =
        || -> Element<'_, Message> { container(identity(&ctx)).width(Length::Fixed(width)).into() };
    let shown =
        capture::inspect_full_window("w6-switcher", view(), (width as u32, 60), "dark", theme);
    let case = format!("{:?} {} {:?} {:?}", chain, width, mode, cube_name);
    // One text: the name. No network label, no coin row.
    assert_eq!(shown.text.len(), 1, "{}: {:?}", case, shown.text);
    let (name, bounds) = shown.text[0].clone();
    let network = network_label(chain);
    assert!(!name.contains(network), "{}: {:?}", case, name);
    if cube_name == long {
        assert!(name.ends_with('…'), "{}: {:?}", case, name);
        assert!(
            long.starts_with(name.trim_end_matches('…')),
            "{}: {:?}",
            case,
            name
        );
        if mode == coincube_ui::theme::palette::ThemeMode::Dark {
            kept.push((width, name.chars().count()));
        }
    } else {
        assert_eq!(name, "Everyday", "{}", case);
    }
    // `.cubeidt.cid1 b`: one 15px line.
    assert!(bounds.height < 24.0, "{}: {:?}", case, bounds);

    let pixels = capture::render_pixels(view(), (width as u32, 60), &theme, None);
    let control = pixels.bounds(&iced::widget::Id::new(CUBE_SWITCHER_ID));
    // The chevron is the last 16px inside the 10px padding.
    let chevron = control.x + control.width - 10.0 - 16.0;
    assert!(
        bounds.x + bounds.width <= chevron - 9.0 + 0.5,
        "{}: the name {:?} runs into the chevron at {}",
        case,
        bounds,
        chevron
    );
    let rest = pixels.at(1, 1);
    let blank = |x: u32, y: u32| {
        coincube_ui::theme::design::separation::delta_e(pixels.at(x, y), rest) < 1.0
    };
    let (top, bottom) = (
        control.y as u32 + 2,
        (control.y + control.height) as u32 - 2,
    );
    // The name is drawn…
    let name_drawn = (bounds.x as u32..(bounds.x + bounds.width) as u32)
        .any(|x| (bounds.y as u32..(bounds.y + bounds.height) as u32).any(|y| !blank(x, y)));
    assert!(name_drawn, "{}: no name drawn", case);
    // …nothing between its end and the chevron…
    for x in (bounds.x + bounds.width).ceil() as u32 + 1..chevron.floor() as u32 - 1 {
        for y in top..bottom {
            assert!(
                blank(x, y),
                "{}: ink at ({}, {}) after the name",
                case,
                x,
                y
            );
        }
    }
    // …and no second line under it (the old network row).
    for x in bounds.x as u32..(bounds.x + bounds.width) as u32 {
        for y in (bounds.y + bounds.height).ceil() as u32 + 2..bottom {
            assert!(
                blank(x, y),
                "{}: ink at ({}, {}) under the name",
                case,
                x,
                y
            );
        }
    }
}

/// ⌘, on macOS and Ctrl+, on Windows and Linux open the Settings sheet.
#[test]
fn settings_shortcut_opens_the_settings_sheet() {
    let comma = keyboard::Key::Character(",".into());
    let other = keyboard::Key::Character(".".into());

    // macOS uses ⌘, (LOGO), not Ctrl+,.
    assert!(crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::LOGO,
        false,
        true,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::CTRL,
        false,
        true,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::LOGO | keyboard::Modifiers::SHIFT,
        false,
        true,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::LOGO | keyboard::Modifiers::ALT,
        false,
        true,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::LOGO,
        true,
        true,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &other,
        keyboard::Modifiers::LOGO,
        false,
        true,
    ));

    // Windows and Linux use Ctrl+,, not ⌘,.
    assert!(crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::CTRL,
        false,
        false,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::LOGO,
        false,
        false,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::CTRL | keyboard::Modifiers::SHIFT,
        false,
        false,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::CTRL | keyboard::Modifiers::ALT,
        false,
        false,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::LOGO | keyboard::Modifiers::CTRL,
        false,
        true,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::LOGO | keyboard::Modifiers::CTRL,
        false,
        false,
    ));
    assert!(!crate::gui::is_settings_shortcut(
        &comma,
        keyboard::Modifiers::CTRL,
        true,
        false,
    ));

    // Platform event dispatch through GUI opens the Settings sheet.
    let result = std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let _guard = crate::app::session::test_guard();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _enter = runtime.enter();
            let dir = tempfile::tempdir().unwrap();
            let root = crate::dir::CoincubeDirectory::new(dir.path().to_path_buf());
            crate::app::settings::global::GlobalSettings::load_or_initialize_preferences(&root)
                .unwrap();
            let mut gui = crate::gui::launcher_gui_for_tests(&root);
            assert!(gui.settings.sheet.is_none());

            let shortcut_event = Event::Keyboard(keyboard::Event::KeyPressed {
                key: comma.clone(),
                modified_key: comma.clone(),
                physical_key: keyboard::key::Physical::Unidentified(
                    keyboard::key::NativeCode::Unidentified,
                ),
                location: keyboard::Location::Standard,
                modifiers: keyboard::Modifiers::COMMAND,
                text: None,
                repeat: false,
            });
            let mapped =
                crate::gui::ignored_shell_key(&shortcut_event, iced::event::Status::Ignored);
            assert_eq!(mapped, Some(crate::gui::Key::Settings));
            assert_eq!(
                crate::gui::ignored_shell_key(&shortcut_event, iced::event::Status::Captured),
                None
            );

            let _ = gui.update(crate::gui::Message::KeyPressed(mapped.unwrap()));
            let sheet = gui
                .settings
                .sheet
                .as_ref()
                .expect("Settings shortcut opens the Settings sheet");
            assert_eq!(sheet.place, crate::gui::settings_sheet::Place::Launcher);
            assert_eq!(sheet.area, crate::gui::settings_sheet::Area::ThisDevice);

            // Pressing Escape closes it again and clears the pressed state.
            let _ = gui.update(crate::gui::Message::KeyPressed(crate::gui::Key::Escape));
            assert!(gui.settings.sheet.is_none());

            // Reconciling a stale Settings sheet also clears the Launcher's pressed state.
            let _ = gui.update(crate::gui::Message::KeyPressed(crate::gui::Key::Settings));
            assert!(gui.settings.sheet.is_some());
            assert!(gui.launcher_settings_pressed());
            gui.settings.sheet.as_mut().unwrap().origin.tab_id = usize::MAX;
            let _ = gui.update(crate::gui::Message::WindowMoved);
            assert!(gui.settings.sheet.is_none());
            assert!(!gui.launcher_settings_pressed());
        })
        .unwrap()
        .join();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

/// The open Connect panel hangs from the Connect control's trailing edge and
/// stays clear of the labeled Settings button in every supported language.
#[test]
fn connect_panel_hangs_from_connect_control_clear_of_settings() {
    load_fonts();
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        14.into(),
        Some("tiny-skia"),
    ))
    .unwrap();
    static CONNECTED: ConnectionStatus = ConnectionStatus::Connected;
    let chrome = BalancePrivacyChrome {
        privacy: BalancePrivacy::Shown,
        busy: false,
        interactive: true,
    };

    for language in [
        coincube_ui::locale::Language::English,
        coincube_ui::locale::Language::Spanish,
    ] {
        coincube_ui::locale::render_in(language, || {
            for size in [Size::new(1024.0, 768.0), Size::new(1440.0, 900.0)] {
                let mut ctx = fixture_context();
                ctx.connect_authenticated = true;
                ctx.connect_email = Some("alex@example.test");
                ctx.connect_stream_status = &CONNECTED;

                let mut closed = top_bar_with_privacy(&ctx, Some(chrome));
                let mut closed_tree = Tree::new(closed.as_widget());
                let closed_node = closed.as_widget_mut().layout(
                    &mut closed_tree,
                    &renderer,
                    &layout::Limits::new(Size::ZERO, size),
                );
                let closed_bounds =
                    focus_snapshot(&mut closed, &mut closed_tree, &closed_node, &renderer).bounds;
                let closed_connect = bounds_of(&closed_bounds, CONNECTION_ID);
                let closed_settings = bounds_of(&closed_bounds, TOP_BAR_SETTINGS_ID);

                ctx.connect.panel_open = true;
                let mut open = top_bar_with_privacy(&ctx, Some(chrome));
                let mut open_tree = Tree::new(open.as_widget());
                let open_node = open.as_widget_mut().layout(
                    &mut open_tree,
                    &renderer,
                    &layout::Limits::new(Size::ZERO, size),
                );
                // Opening the panel never moves top-bar controls or changes the bar height.
                assert_eq!(open_node.bounds().height, closed_node.bounds().height);
                let open_bounds =
                    focus_snapshot(&mut open, &mut open_tree, &open_node, &renderer).bounds;
                let connect = bounds_of(&open_bounds, CONNECTION_ID);
                let settings = bounds_of(&open_bounds, TOP_BAR_SETTINGS_ID);
                assert_eq!(connect, closed_connect, "{:?} {:?}", language, size);
                assert_eq!(settings, closed_settings, "{:?} {:?}", language, size);

                // Tab moves from Connect straight into its panel, then on to Settings.
                operate(
                    &mut open,
                    &mut open_tree,
                    &open_node,
                    &renderer,
                    focusable::focus::<()>(Id::new(CONNECTION_ID)),
                );
                for expected in [CONNECT_PANEL_ACCOUNT_ID, TOP_BAR_SETTINGS_ID] {
                    operate(
                        &mut open,
                        &mut open_tree,
                        &open_node,
                        &renderer,
                        focusable::focus_next::<()>(),
                    );
                    assert_eq!(
                        focus_snapshot(&mut open, &mut open_tree, &open_node, &renderer).focused,
                        vec![Id::new(expected)],
                        "{:?} {:?}",
                        language,
                        size
                    );
                }

                // The overlay aligns with Connect's trailing edge, strictly left of
                // Settings by the top-bar gap.
                let viewport = Rectangle::with_size(size);
                let mut overlay = open
                    .as_widget_mut()
                    .overlay(
                        &mut open_tree,
                        Layout::new(&open_node),
                        &renderer,
                        &viewport,
                        Vector::ZERO,
                    )
                    .expect("open Connect panel overlay");
                let overlay_node = overlay.as_overlay_mut().layout(&renderer, size);
                let mut panel_node = &overlay_node;
                while panel_node.bounds().size() == size && panel_node.children().len() == 1 {
                    panel_node = &panel_node.children()[0];
                }
                let panel = panel_node.bounds();
                assert_eq!(panel.width, 360.0, "{:?} {:?}", language, size);
                let connect_right = connect.x + connect.width;
                assert!(
                    (panel.x + panel.width - connect_right).abs() <= 0.5,
                    "{:?} {:?}: panel={:?} connect={:?}",
                    language,
                    size,
                    panel,
                    connect
                );
                assert!(
                    panel.x + panel.width <= settings.x - bar::GAP + 0.5,
                    "{:?} {:?}: panel={:?} overlaps settings={:?}",
                    language,
                    size,
                    panel,
                    settings
                );
                assert!(
                    panel.y > connect.y + connect.height,
                    "{:?} {:?}: panel={:?} overlaps connect={:?}",
                    language,
                    size,
                    panel,
                    connect
                );
                assert!(!panel.intersects(&settings), "{:?} {:?}", language, size);
                assert!(!panel.intersects(&connect), "{:?} {:?}", language, size);

                // Clicking Settings while the panel is open dismisses the panel.
                let mut messages = Vec::new();
                let mut shell = iced::advanced::Shell::new(&mut messages);
                overlay.as_overlay_mut().update(
                    &Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                    Layout::new(&overlay_node),
                    mouse::Cursor::Available(settings.center()),
                    &renderer,
                    &mut iced::advanced::clipboard::Null,
                    &mut shell,
                );
                assert!(
                    matches!(messages.as_slice(), [Message::CloseConnectPanel]),
                    "{:?} {:?}: {:?}",
                    language,
                    size,
                    messages
                );
            }
        });
    }
}
