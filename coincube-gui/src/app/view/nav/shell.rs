//! The single text sidebar shared by every open-Cube panel.
//!
//! Keep routes in the existing `Menu` model while screen families migrate.
//! Settings and Tools each have one home here; old destination handlers stay
//! reachable without rendering a second or third rail.

use super::{marketplace, NavContext, SubItem};
use crate::{
    app::{
        features,
        menu::{CubeSettingsOption, CubeSubMenu, Menu, SparkSubMenu, VaultSubMenu},
        settings::preferences::PreferenceChange,
        state::preferences::{BalancePrivacy, BalancePrivacyChrome},
        view::{settings::page, shared::glyph, Message},
        ConnectLight, ConnectionStatus,
    },
    chain::{ChainId, ChainIdExt},
};
use coincube_ui::locale::copy as localized_copy;
use coincube_ui::{
    component::{cube_mark, design::top_bar as bar},
    font,
    icon::shop_icon,
    theme,
    widget::{action::Action, floating::Floating, Column, ColumnExt, Element, Row, Text},
};
use iced::{
    advanced::widget::Id,
    widget::{column, container, row, rule, scrollable, text, Space},
    Alignment, Length,
};

/// Connect live updates and device registration (Cube Settings → Connections).
pub const CONNECT_CONNECTIONS_ROUTE: Menu =
    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Connections));

/// Whether `menu` is a Settings route, whichever scope it is in. The
/// sidebar then selects Settings rather than the wallet the scope names.
pub fn is_settings(menu: &Menu) -> bool {
    matches!(
        menu,
        Menu::Cube(CubeSubMenu::Settings(_))
            | Menu::Vault(VaultSubMenu::Settings(_))
            | Menu::Spark(SparkSubMenu::Settings(_))
    )
}

pub const FULL_WIDTH: f32 = 248.0;
pub const COMPACT_WIDTH: f32 = 208.0;
pub const TOP_BAR_HEIGHT: f32 = bar::HEIGHT;
pub const LAUNCHER_RETURN_ID: &str = "tenshu.launcher.return";
pub const CUBE_SWITCHER_ID: &str = "tenshu.cube.switcher";
pub const CUBE_LOCK_ID: &str = "tenshu.cube.lock.ask";
pub const CUBE_LOCK_CANCEL_ID: &str = "tenshu.cube.lock.cancel";
pub const SETTINGS_ID: &str = "tenshu.shell.settings";
/// The Connect control. One id in every state, so a status change while it
/// has focus keeps focus on it.
pub const CONNECTION_ID: &str = "tenshu.connect.status";
pub const CONNECT_PANEL_ACCOUNT_ID: &str = "tenshu.connect.panel.account";
pub const CONNECT_PANEL_SETTINGS_ID: &str = "tenshu.connect.panel.settings";
pub const CONNECT_PANEL_SIGN_IN_ID: &str = "tenshu.connect.panel.sign-in";
pub const CONNECT_PANEL_NOT_NOW_ID: &str = "tenshu.connect.panel.not-now";
pub const CONNECT_PANEL_TRY_AGAIN_ID: &str = "tenshu.connect.panel.try-again";
pub const MIDDLE_SCROLL_ID: &str = "tenshu.shell.middle-scroll";
pub const BALANCE_PRIVACY_ID: &str = "tenshu.balance-privacy.toggle";
pub const TOP_BAR_SETTINGS_ID: &str = "tenshu.shell.top-bar-settings";

/// Innermost shell dismissal. The GUI owns Escape dispatch; this helper only
/// identifies the existing harmless intent for the currently open disclosure.
pub fn escape_intent(state: ShellState) -> Option<Message> {
    if state.connect_open {
        Some(Message::CloseConnectPanel)
    } else if state.lock_confirmation {
        Some(Message::CancelCubeLock)
    } else if state.switcher_open {
        Some(Message::ToggleCubeSwitcher)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct ShellState {
    pub switcher_open: bool,
    /// The Connect control's panel is open.
    pub connect_open: bool,
    pub lock_confirmation: bool,
    pub backup_attention: Option<&'static str>,
}

pub(crate) fn network_label(network: ChainId) -> &'static str {
    match network {
        // The mainnets' names are words; the test networks' are proper names.
        ChainId::Bitcoin => coincube_ui::locale::copy("Bitcoin mainnet"),
        ChainId::BitcoinBlake2b => coincube_ui::locale::copy("Bitcoin Blake2b mainnet"),
        other => other.label(),
    }
}

pub(crate) fn short_cube_name(name: &str) -> String {
    // Names are persisted without a length limit and may contain line breaks.
    // Keep fixed sidebar regions to one short, predictable label. The cut
    // counts graphemes, so an accent, an emoji sequence or a flag is never
    // split from the rest of its character.
    use unicode_segmentation::UnicodeSegmentation;
    let flat: String = name
        .chars()
        .map(|ch| {
            if ch.is_whitespace() || ch.is_control() {
                ' '
            } else {
                ch
            }
        })
        .collect();
    let mut graphemes = flat.graphemes(true);
    let prefix: String = graphemes.by_ref().take(16).collect();
    if graphemes.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

fn muted<'a>(label: impl Into<String>, size: u32) -> Text<'a> {
    text(label.into())
        .size(size)
        .style(|t: &theme::Theme| iced::widget::text::Style {
            color: Some(t.colors.shell.muted),
        })
}

use crate::app::view::shared::connect_control::{
    self as shared_connect, chip_button, ConnectDetail, CHIP_RADIUS,
};

/// Legacy entry point for callers without the GUI privacy owner. Cube routes
/// mount `top_bar_with_privacy` from the shared dashboard shell.
pub fn top_bar<'a>(ctx: &NavContext<'a>) -> Element<'a, Message> {
    top_bar_with_privacy(ctx, None)
}

pub fn balance_privacy_label(chrome: BalancePrivacyChrome) -> &'static str {
    match (chrome.busy, chrome.privacy, chrome.intent().is_some()) {
        (true, _, _) => localized_copy("Saving balance privacy…"),
        (false, BalancePrivacy::Unresolved, true) => {
            localized_copy("Balances hidden for now. Show balances")
        }
        (false, BalancePrivacy::Unresolved, false) => {
            localized_copy("Balances hidden until your choice loads")
        }
        (false, BalancePrivacy::Hidden, true) => localized_copy("Show balances"),
        (false, BalancePrivacy::Hidden, false) => localized_copy("Balances hidden"),
        (false, BalancePrivacy::HiddenLocally, true) => {
            localized_copy("Balances hidden now. Retry Hide")
        }
        (false, BalancePrivacy::HiddenLocally, false) => localized_copy("Balances hidden now"),
        (false, BalancePrivacy::Shown, true) => localized_copy("Hide balances"),
        (false, BalancePrivacy::Shown, false) => localized_copy("Balances shown"),
    }
}

/// The balances eye on every bar: shut while amounts are masked, pressed
/// while the choice is to hide them, and inert while a change is saving. It
/// emits only the existing device-preference intent.
pub fn balance_privacy_eye<'a, M: Clone + 'static>(
    id: impl Into<Id>,
    chrome: BalancePrivacyChrome,
    focus_intent: fn(Id) -> M,
    on_change: fn(PreferenceChange) -> M,
) -> bar::IconAction<'a, M> {
    let glyph = if chrome.privacy.masks_amounts() {
        bar::EYE_SHUT
    } else {
        bar::EYE_OPEN
    };
    bar::icon_action(id, glyph, balance_privacy_label(chrome), focus_intent)
        .on_press_maybe(chrome.intent().map(on_change))
        .pressed(matches!(
            chrome.privacy,
            BalancePrivacy::Hidden | BalancePrivacy::HiddenLocally
        ))
}

pub fn top_bar_with_privacy<'a>(
    ctx: &NavContext<'a>,
    privacy: Option<BalancePrivacyChrome>,
) -> Element<'a, Message> {
    // The Connect panel hangs from the control's own trailing edge, clear of
    // Settings regardless of its localized width, and covers the page rather
    // than pushing it down.
    let mut connect = Column::new()
        .align_x(Alignment::End)
        .push(connect_control(ctx));
    if ctx.connect.panel_open {
        connect = connect.push(
            Floating::new(connect_panel(ctx))
                .hang()
                .align_x(iced::alignment::Horizontal::Right)
                .gap(8.0)
                .on_dismiss(Message::CloseConnectPanel),
        );
    }
    let mut top = bar::top_bar(
        bar::brand_action(
            LAUNCHER_RETURN_ID,
            Message::FocusAction,
            Message::OpenLauncher,
        ),
        bar::settings(
            TOP_BAR_SETTINGS_ID,
            Message::FocusAction,
            Message::OpenSettings,
        ),
    );
    // The test-network tag beside the wordmark (S1). The bar is pinned
    // above the page, so the tag can't be scrolled away.
    if let Some(tag) = crate::chain::test_network_tag(ctx.network) {
        top = top.lead(tag);
    }
    let top: Element<'a, Message> = top
        .eye(privacy.map(|chrome| {
            balance_privacy_eye(
                BALANCE_PRIVACY_ID,
                chrome,
                Message::FocusAction,
                Message::ChangeDevicePreference,
            )
        }))
        .chip(connect)
        .into();
    // The quiet rule under the bar, as on the Launcher.
    // A dialog over the page leaves this bar undimmed: it carries the
    // test-network tag (S1), which a scrim would make unreadable.
    container(column![top, bar::rule()])
        .id(Id::new(coincube_ui::widget::modal::UNDIMMED_ID))
        .into()
}

/// The light Connect shows: none while signed out by the user, red while
/// signed out by Connect, otherwise the live-updates light.
fn connect_light(ctx: &NavContext<'_>) -> Option<ConnectLight> {
    if !ctx.connect_authenticated {
        return ctx.connect.signed_out_by.map(|_| ConnectLight::NeedsYou);
    }
    ctx.connect_stream_status.light()
}

/// The control's accessible name: the account, plus what its light means.
fn connect_label(ctx: &NavContext<'_>) -> String {
    if !ctx.connect_authenticated {
        return match ctx.connect.signed_out_by {
            Some(crate::app::SignedOutBy::ComputerRemoved) => "Connect: Sign in, needs attention: \
                 this computer was removed from your Connect account"
                .to_owned(),
            Some(crate::app::SignedOutBy::SessionEnded) => {
                "Connect: Sign in, needs attention: your Connect session ended".to_owned()
            }
            None => "Connect: Sign in".to_owned(),
        };
    }
    let account = match ctx.connect_email {
        Some(email) => format!("Connect account, {email}"),
        None => "Connect account".to_owned(),
    };
    let meaning = match ctx.connect_stream_status {
        ConnectionStatus::Inactive => return account,
        ConnectionStatus::Connected => localized_copy("live updates on"),
        ConnectionStatus::Connecting => "connecting",
        ConnectionStatus::Reconnecting | ConnectionStatus::Renewing => "reconnecting",
        ConnectionStatus::Offline => localized_copy("offline: no internet connection"),
        ConnectionStatus::RenewFailed => {
            localized_copy("needs attention: couldn’t reconnect this computer")
        }
    };
    format!("{account}, {meaning}")
}

/// The Connect control (`Connect · {email}`, `Connect · Offline` or
/// `Connect · Sign in`): one control for the account and this computer's
/// live updates, with a status light on the account glyph.
fn connect_control<'a>(ctx: &NavContext<'a>) -> Element<'a, Message> {
    let signed_in = ctx.connect_authenticated;
    let has_panel = signed_in || ctx.connect.signed_out_by.is_some();
    let detail = if !signed_in {
        ConnectDetail::SignIn
    } else if *ctx.connect_stream_status == ConnectionStatus::Offline {
        ConnectDetail::Offline
    } else {
        ConnectDetail::Account(ctx.connect_email.unwrap_or("Signed in"))
    };
    shared_connect::connect_control(
        shared_connect::ConnectControl {
            id: Id::new(CONNECTION_ID),
            detail,
            light: connect_light(ctx),
            light_dim: ctx.connect.light_dim,
            chevron: has_panel,
            open: ctx.connect.panel_open,
            label: connect_label(ctx),
        },
        Some(if has_panel {
            Message::ToggleConnectPanel
        } else {
            Message::OpenConnectSignIn
        }),
        Message::FocusAction,
    )
}

/// Which panel control takes focus when the panel opens: the notice's first
/// action when there is one, otherwise Connect account.
pub fn connect_panel_first_focus(cache: &crate::app::cache::Cache) -> Id {
    if !cache.connect_authenticated && cache.connect_signed_out_by.is_some() {
        Id::from(CONNECT_PANEL_SIGN_IN_ID)
    } else if cache.connect_stream_status == ConnectionStatus::RenewFailed {
        Id::from(CONNECT_PANEL_TRY_AGAIN_ID)
    } else {
        Id::from(CONNECT_PANEL_ACCOUNT_ID)
    }
}

/// A footer link in the panel (`.mi`): a label and a chevron.
fn panel_link<'a>(
    id: &'static str,
    label: &'static str,
    on_press: Message,
) -> Element<'a, Message> {
    Action::new(
        id,
        row![
            text(label).size(13).width(Length::Fill),
            glyph::glyph(glyph::CHEVRON_RIGHT, 16.0, glyph::muted),
        ]
        .align_y(Alignment::Center),
        Message::FocusAction,
    )
    .width(Length::Fill)
    .padding([9, 10])
    .style(chip_button)
    .focus_radius(CHIP_RADIUS)
    .on_press(on_press)
    .into()
}

fn rule_line<'a>() -> Element<'a, Message> {
    rule::horizontal(1).into()
}

/// The Connect panel: the account, live updates on this computer, a notice
/// only when the user has something to do, and a Vault line only when a
/// Vault that uses Connect has stopped updating.
fn connect_panel<'a>(ctx: &NavContext<'a>) -> Element<'a, Message> {
    let signed_in = ctx.connect_authenticated;
    let account = ctx
        .connect_email
        .filter(|_| signed_in)
        .unwrap_or("Connect account");
    let head = row![
        container(glyph::glyph(glyph::USER, 18.0, glyph::accent))
            .center_x(Length::Fixed(36.0))
            .center_y(Length::Fixed(36.0))
            .style(|t: &theme::Theme| iced::widget::container::Style {
                background: Some(t.colors.shell.background.into()),
                border: iced::Border {
                    radius: 18.0.into(),
                    ..Default::default()
                },
                ..Default::default()
            }),
        column![
            text(account)
                .size(14)
                .font(font::SEMIBOLD)
                .wrapping(text::Wrapping::WordOrGlyph),
            muted(
                localized_copy(if signed_in {
                    "Signed in to COINCUBE | Connect"
                } else {
                    "Signed out of COINCUBE | Connect"
                }),
                12,
            ),
        ]
        .spacing(2),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let mut body = Column::new().spacing(6);
    let mut foot: Vec<Element<'a, Message>> = Vec::new();
    match ctx.connect.signed_out_by.filter(|_| !signed_in) {
        Some(reason) => {
            body = body
                .push(text(reason.title()).size(14).font(font::SEMIBOLD))
                .push(muted(reason.detail(), 13))
                .push(Space::new().height(Length::Fixed(8.0)))
                .push(
                    row![
                        page::primary(
                            CONNECT_PANEL_SIGN_IN_ID,
                            "Sign in",
                            Some(Message::OpenConnectSignIn)
                        ),
                        page::button(
                            CONNECT_PANEL_NOT_NOW_ID,
                            "Not now",
                            Some(Message::DismissConnectSignOut)
                        ),
                    ]
                    .spacing(8),
                );
        }
        None => {
            let status = *ctx.connect_stream_status;
            let kind = match status {
                ConnectionStatus::Connected => page::Status::Ok,
                ConnectionStatus::Inactive | ConnectionStatus::Connecting => page::Status::Busy,
                ConnectionStatus::Reconnecting | ConnectionStatus::Renewing => page::Status::Warn,
                ConnectionStatus::Offline | ConnectionStatus::RenewFailed => page::Status::Off,
            };
            body = body.push(
                row![
                    text(localized_copy("Live updates on this computer"))
                        .size(13)
                        .font(font::MEDIUM)
                        .width(Length::Fill),
                    page::status(kind, localized_copy(status.word())),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            );
            if let Some(line) = status.line() {
                body = body.push(muted(line, 13));
            }
            if status == ConnectionStatus::RenewFailed {
                body = body
                    .push(Space::new().height(Length::Fixed(6.0)))
                    .push(rule_line())
                    .push(Space::new().height(Length::Fixed(6.0)))
                    .push(
                        text(crate::app::RENEW_FAILED_TITLE)
                            .size(14)
                            .font(font::SEMIBOLD),
                    )
                    .push(muted(crate::app::renew_failed_detail(), 13))
                    .push(Space::new().height(Length::Fixed(8.0)))
                    .push(page::primary(
                        CONNECT_PANEL_TRY_AGAIN_ID,
                        localized_copy("Try again"),
                        Some(Message::Settings(
                            crate::app::view::SettingsMessage::ReregisterConnectDevice,
                        )),
                    ));
            } else {
                foot.push(panel_link(
                    CONNECT_PANEL_ACCOUNT_ID,
                    coincube_ui::locale::copy("Connect account"),
                    Message::OpenConnectSwitchAccount,
                ));
            }
            foot.push(panel_link(
                CONNECT_PANEL_SETTINGS_ID,
                coincube_ui::locale::copy("Connections settings"),
                Message::Menu(CONNECT_CONNECTIONS_ROUTE),
            ));
        }
    }
    if let Some(alert) = ctx.connect.vault_alert.filter(|a| a.via_connect) {
        body = body
            .push(Space::new().height(Length::Fixed(6.0)))
            .push(rule_line())
            .push(Space::new().height(Length::Fixed(6.0)));
        body = body
            .push(
                row![
                    row![
                        glyph::glyph(glyph::SHIELD, 16.0, glyph::muted),
                        text(wallet_label("Vault", ctx.vault_alias))
                            .size(13)
                            .font(font::MEDIUM),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .width(Length::Fill),
                    vault_status(alert),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .push(muted(alert.panel_line(), 13));
    }

    let mut panel = column![container(head).padding([14, 16])]
        .push(rule_line())
        .push(container(body).padding([14, 16]));
    if !foot.is_empty() {
        panel = panel
            .push(rule_line())
            .push(container(Column::with_children(foot).spacing(2)).padding(6));
    }
    container(panel)
        .width(Length::Fixed(360.0))
        .style(theme::container::shell_menu)
        .into()
}

/// The Vault's status word while it isn't updating: Offline grey,
/// Reconnecting… and Not updating amber.
pub fn vault_status<'a>(alert: &crate::app::VaultAlert) -> Element<'a, Message> {
    let kind = match alert.stall {
        crate::app::VaultStall::Offline => page::Status::Off,
        _ => page::Status::Warn,
    };
    page::status(kind, alert.word())
}

/// A rail icon: the canvas's stroke glyph, or a font icon where the canvas
/// draws none (Marketplace).
enum NavIcon {
    Glyph(&'static str),
    Font(Text<'static>),
}

/// A wallet row's label: `Spark · Daily spending`, or plain `Spark` while the
/// wallet has no name. The name is cut like the Cube name above it.
pub(crate) fn wallet_label(wallet: &str, name: Option<&str>) -> String {
    match name.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => format!("{wallet} · {}", short_cube_name(name)),
        None => wallet.to_owned(),
    }
}

fn nav_row<'a>(
    label: impl Into<String>,
    icon: Option<NavIcon>,
    active: bool,
    message: Option<Message>,
    nested: bool,
    disabled_reason: Option<String>,
) -> Element<'a, Message> {
    let key = label.into();
    let label = localized_copy(&key).to_owned();
    nav_row_with_key(key, label, icon, active, message, nested, disabled_reason)
}

/// A top-level row with the Vault's alert dot after its label.
fn nav_row_alert<'a>(
    key: String,
    label: String,
    icon: Option<NavIcon>,
    active: bool,
    message: Option<Message>,
    alert: bool,
) -> Element<'a, Message> {
    nav_row_inner(key, label, icon, active, message, false, None, alert, false)
}

/// A Cube menu row (`.menu .mi b`): its label at Mobile's medium weight.
fn menu_row<'a>(label: &str, icon: &'static str, message: Message) -> Element<'a, Message> {
    let key = label.to_owned();
    let label = localized_copy(&key).to_owned();
    nav_row_inner(
        key,
        label,
        Some(NavIcon::Glyph(icon)),
        false,
        Some(message),
        false,
        None,
        false,
        true,
    )
}

/// A row whose focus ID comes from `key`, not its label, so a label that
/// carries a user-chosen name keeps one ID whatever the name.
fn nav_row_with_key<'a>(
    key: String,
    label: String,
    icon: Option<NavIcon>,
    active: bool,
    message: Option<Message>,
    nested: bool,
    disabled_reason: Option<String>,
) -> Element<'a, Message> {
    nav_row_inner(
        key,
        label,
        icon,
        active,
        message,
        nested,
        disabled_reason,
        false,
        false,
    )
}

/// `menu` sets the label at the medium weight of a menu row (`.mi b`).
#[allow(clippy::too_many_arguments)]
fn nav_row_inner<'a>(
    key: String,
    label: String,
    icon: Option<NavIcon>,
    active: bool,
    message: Option<Message>,
    nested: bool,
    disabled_reason: Option<String>,
    alert: bool,
    menu: bool,
) -> Element<'a, Message> {
    let mut body: Row<Message> = Row::new().spacing(10).align_y(Alignment::Center);
    if nested {
        body = body.push(Space::new().width(Length::Fixed(18.0)));
    }
    // `.ni .ic` is muted; `.ni.on .ic` takes the accent ink.
    let tint = if active { glyph::accent } else { glyph::muted };
    match icon {
        Some(NavIcon::Glyph(source)) => body = body.push(glyph::glyph(source, 18.0, tint)),
        Some(NavIcon::Font(icon)) => {
            body = body.push(icon.size(17).width(Length::Fixed(18.0)).style(
                move |t: &theme::Theme| iced::widget::text::Style {
                    color: Some(tint(t)),
                },
            ))
        }
        None => {}
    }
    // `.ni.on { font-weight: 600 }`. `.ni .lbl { overflow-wrap: anywhere }`:
    // a long wallet name wraps inside the row rather than running past it.
    body = body.push(
        text(label)
            .size(if nested { 13 } else { 14 })
            .font(if active {
                font::SEMIBOLD
            } else if menu {
                font::MEDIUM
            } else {
                font::REGULAR
            })
            .width(Length::Fill)
            .wrapping(text::Wrapping::WordOrGlyph),
    );
    // `.ni .nd`: the Vault's alert dot, in the warning colour.
    if alert {
        body = body.push(
            container(Space::new())
                .width(Length::Fixed(8.0))
                .height(Length::Fixed(8.0))
                .style(|t: &theme::Theme| iced::widget::container::Style {
                    background: Some(t.colors.shell.warn.into()),
                    border: iced::Border {
                        radius: 4.0.into(),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
        );
    }
    let id = nav_row_focus_id(&key, &message, nested);
    let mut button = Action::new(id, body, Message::FocusAction)
        .width(Length::Fill)
        .padding([9, 10])
        .style(if active {
            theme::button::shell_nav_active
        } else {
            theme::button::shell_nav
        });
    if let Some(message) = message {
        button = button.on_press(message);
    }
    let row: Element<'a, Message> = button.into();
    if let Some(reason) = disabled_reason {
        iced::widget::tooltip(
            row,
            container(muted(localized_copy(&reason), 12))
                .padding([6, 10])
                .style(theme::container::shell_menu),
            iced::widget::tooltip::Position::Right,
        )
        .gap(6)
        .into()
    } else {
        row
    }
}

fn nav_row_focus_id(key: &str, message: &Option<Message>, nested: bool) -> String {
    if nested {
        format!("tenshu.shell.sub.{key}.{message:?}")
    } else {
        match key {
            "Lock Cube" => CUBE_LOCK_ID.to_owned(),
            "Settings" => SETTINGS_ID.to_owned(),
            "All Cubes" => "tenshu.launcher.all-cubes".to_owned(),
            _ => format!("tenshu.shell.nav.{key}"),
        }
    }
}

fn route<'a>(
    label: impl Into<String>,
    icon: Option<NavIcon>,
    menu: &Menu,
    to: Menu,
    nested: bool,
) -> Element<'a, Message> {
    let active = menu == &to;
    nav_row(label, icon, active, Some(Message::Menu(to)), nested, None)
}

fn subitem<'a>(menu: &Menu, item: SubItem, label: Option<&str>) -> Element<'a, Message> {
    let active = item.disabled_reason.is_none() && (item.matches)(menu);
    let disabled_reason = item.disabled_reason;
    nav_row(
        label.unwrap_or(item.label),
        None,
        active,
        disabled_reason
            .is_none()
            .then_some(Message::Menu(item.route)),
        true,
        disabled_reason,
    )
}

/// `.gh`: a 13px semibold muted group heading.
fn section(label: &'static str) -> Element<'static, Message> {
    container(muted(label, 13).font(font::SEMIBOLD))
        .padding(iced::Padding {
            top: 22.0,
            right: 10.0,
            bottom: 6.0,
            left: 10.0,
        })
        .into()
}

fn identity<'a>(ctx: &NavContext<'a>) -> Element<'a, Message> {
    // `.cubeid` with `.cubeidt.cid1`: the Cube's mark, in the style its owner
    // chose, and its name on one line. The network is not named here: a test
    // network has the tag beside the wordmark (S1), and the page subtitle
    // starts with the coin.
    let avatar: Element<'a, Message> = cube_mark::cube_mark(ctx.mark_style, ctx.mark_seed, 36.0);
    let control = Action::new(
        CUBE_SWITCHER_ID,
        row![
            avatar,
            switcher_name(ctx.cube_name),
            // `.side .cv`: one muted 16px chevron; the open menu shows the state.
            glyph::glyph(glyph::CHEVRON_DOWN, 16.0, glyph::muted),
        ]
        .spacing(9)
        .align_y(Alignment::Center),
        Message::FocusAction,
    )
    .padding([8, 10])
    .width(Length::Fill)
    .style(theme::button::shell_nav)
    .on_press(Message::ToggleCubeSwitcher);
    container(control).padding([4, 8]).into()
}

/// Graphemes of a Cube name the switcher lays out before cutting it to its
/// width. Names have no length limit; no sidebar width shows more than this.
const SWITCHER_NAME_GRAPHEMES: usize = 64;

/// The switcher's name (`.cubeidt.cid1 b`): 15px semibold ink, one line,
/// cut with an ellipsis where it meets the chevron at either sidebar width.
fn switcher_name<'a>(cube_name: &str) -> Element<'a, Message> {
    use unicode_segmentation::UnicodeSegmentation;
    let name = if cube_name.trim().is_empty() {
        "Cube".to_owned()
    } else {
        // One line: breaks and other whitespace read as spaces, as in
        // [`short_cube_name`].
        cube_name
            .chars()
            .map(|ch| {
                if ch.is_whitespace() || ch.is_control() {
                    ' '
                } else {
                    ch
                }
            })
            .collect::<String>()
            .graphemes(true)
            .take(SWITCHER_NAME_GRAPHEMES)
            .collect()
    };
    coincube_ui::widget::one_line::one_line(name)
        .size(15)
        .font(font::SEMIBOLD)
        .into()
}

/// The Cube menu's surface: the floating panel, shadowed and unoutlined.
const SWITCHER_MENU_STYLE: fn(&theme::Theme) -> iced::widget::container::Style =
    theme::design::surface::panel;

fn switcher_menu<'a>(ctx: &NavContext<'a>, state: ShellState) -> Element<'a, Message> {
    let mut items: Column<Message> =
        column![menu_row("All Cubes", glyph::GRID, Message::OpenLauncher)].spacing(4);
    if state.lock_confirmation {
        let prompt = format!(
            "Lock {} and open the Launcher?",
            short_cube_name(ctx.cube_name)
        );
        let full_name = container(
            scrollable(
                muted(ctx.cube_name, 12).wrapping(iced::widget::text::Wrapping::WordOrGlyph),
            )
            .width(Length::Fixed(200.0))
            .height(Length::Fixed(120.0)),
        )
        .padding([6, 10])
        .style(theme::container::shell_menu);
        items = items
            .push(iced::widget::tooltip(
                muted(prompt, 13).wrapping(iced::widget::text::Wrapping::WordOrGlyph),
                full_name,
                iced::widget::tooltip::Position::Right,
            ))
            .push(
                row![
                    container(
                        Action::new(
                            "tenshu.cube.lock.confirm",
                            text("Lock").size(13),
                            Message::FocusAction
                        )
                        .padding([6, 12])
                        .style(theme::button::primary)
                        .on_press(Message::LockCubeToLauncher)
                    )
                    .id("cube-lock-confirm"),
                    container(
                        Action::new(
                            CUBE_LOCK_CANCEL_ID,
                            text("Cancel").size(13),
                            Message::FocusAction
                        )
                        .padding([6, 12])
                        .style(theme::button::shell_nav)
                        .on_press(Message::CancelCubeLock)
                    )
                    .id("cube-lock-cancel"),
                ]
                .spacing(8),
            );
    } else {
        items = items.push(menu_row("Lock Cube", glyph::LOCK, Message::AskCubeLock));
    }
    // `.menu{border:0}`: the Cube menu floats over the sidebar, so its fill
    // and shadow set it apart and it has no outline.
    container(items)
        .padding(7)
        .style(SWITCHER_MENU_STYLE)
        .into()
}

fn activity_route(_ctx: &NavContext<'_>) -> Option<Menu> {
    Some(Menu::Cube(CubeSubMenu::Activity))
}

/// Marketplace is the one sidebar entry with children (P2P, Buy/Sell), as
/// on the canvas. Wallets have none: Send, Receive and their history are
/// reached from each wallet's own page.
fn marketplace_children<'a>(menu: &Menu, ctx: &NavContext<'a>) -> Vec<Element<'a, Message>> {
    marketplace::items(ctx)
        .into_iter()
        .map(|item| subitem(menu, item, None))
        .collect()
}

pub const BACKUP_ATTENTION_ID: &str = "tenshu.shell.backup-attention";

/// `.attn` text size: the 13px step (Phase 2 W3), not 12.5.
const BACKUP_ATTENTION_SIZE: f32 = 13.0;
/// `.attn::before { width: 8px }`: the warn dot.
const BACKUP_ATTENTION_DOT: f32 = 8.0;

/// The sidebar's backup reminder (`.attn`, Phase 2): no box and no fill at
/// rest, like the nav rows around it. Hover takes the light hover fill.
fn backup_attention_style(
    t: &theme::Theme,
    status: iced::widget::button::Status,
) -> iced::widget::button::Style {
    let shell = t.colors.shell;
    let hovered = matches!(
        status,
        iced::widget::button::Status::Hovered | iced::widget::button::Status::Pressed
    );
    iced::widget::button::Style {
        background: hovered.then_some(iced::Background::Color(shell.hover)),
        text_color: shell.ink,
        border: iced::Border {
            radius: 8.0.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// `.attn`: one row in the sidebar, a warn dot, the backup status in
/// the ink and "Review" in the muted ink, on the 13px step. The warning
/// lives in the dot; the row has no box (see [`backup_attention_style`]).
fn backup_attention<'a>(label: &'static str) -> Element<'a, Message> {
    let dot = container(Space::new())
        .width(BACKUP_ATTENTION_DOT)
        .height(BACKUP_ATTENTION_DOT)
        .style(|t: &theme::Theme| container::Style {
            background: Some(t.colors.shell.warn.into()),
            border: iced::Border {
                radius: (BACKUP_ATTENTION_DOT / 2.0).into(),
                ..Default::default()
            },
            ..Default::default()
        });
    let body = row![
        dot,
        // The label takes the room that is left and wraps there only when it
        // must, so a long translation ("Sin Kit de recuperación") never
        // pushes "Review" out of the row at the compact sidebar width.
        text(localized_copy(label))
            .size(BACKUP_ATTENTION_SIZE)
            .font(font::MEDIUM)
            .width(Length::Fill)
            .wrapping(iced::widget::text::Wrapping::Word)
            .style(|t: &theme::Theme| iced::widget::text::Style {
                color: Some(t.colors.shell.ink),
            }),
        text(localized_copy("Review"))
            .size(BACKUP_ATTENTION_SIZE)
            .wrapping(iced::widget::text::Wrapping::None)
            .style(|t: &theme::Theme| iced::widget::text::Style {
                color: Some(t.colors.shell.muted),
            }),
    ]
    .spacing(9)
    .align_y(Alignment::Center);
    container(
        Action::new(BACKUP_ATTENTION_ID, body, Message::FocusAction)
            .width(Length::Fill)
            .padding([8, 10])
            .style(backup_attention_style)
            .on_press(Message::Menu(Menu::Cube(CubeSubMenu::Settings(
                CubeSettingsOption::Recovery,
            )))),
    )
    // The nav column's 10px inset, so the dot lines up with the nav icons.
    .padding(iced::Padding {
        top: 0.0,
        right: 10.0,
        bottom: 4.0,
        left: 10.0,
    })
    .into()
}

fn append_wallet_rows<'a>(
    mut middle: Column<'a, Message>,
    menu: &Menu,
    ctx: &NavContext<'a>,
    settings_active: bool,
) -> Column<'a, Message> {
    if !ctx.network.is_blake2b() {
        let spark_reason = features::spark(ctx.network).reason().map(str::to_owned);
        middle = middle.push(nav_row_with_key(
            "Spark".to_owned(),
            wallet_label("Spark", ctx.spark_alias),
            Some(NavIcon::Glyph(glyph::SPARK_STROKE)),
            matches!(menu, Menu::Spark(_)) && !settings_active,
            spark_reason
                .is_none()
                .then_some(Message::Menu(Menu::Spark(SparkSubMenu::Overview))),
            false,
            spark_reason,
        ));
    }
    if ctx.has_vault || ctx.has_imported_bitcoin {
        let label = wallet_label("Vault", ctx.vault_alias);
        let vault = nav_row_alert(
            "Vault".to_owned(),
            label.clone(),
            Some(NavIcon::Glyph(glyph::SHIELD)),
            matches!(menu, Menu::Vault(_)) && !settings_active,
            Some(Message::Menu(Menu::Vault(VaultSubMenu::Overview))),
            ctx.connect.vault_alert.is_some(),
        );
        // The dot is never the only signal: the name says it too.
        middle = middle.push(match ctx.connect.vault_alert {
            Some(alert) => bar::accessible(
                vault,
                format!(
                    "{label} ({})",
                    alert.word().trim_end_matches('…').to_lowercase()
                ),
            ),
            None => vault,
        });
    } else {
        middle = middle.push(nav_row(
            "Set up Vault",
            Some(NavIcon::Glyph(glyph::SHIELD)),
            false,
            Some(Message::SetupVault),
            false,
            None,
        ));
    }
    middle
}

fn append_marketplace_rows<'a>(
    mut middle: Column<'a, Message>,
    menu: &Menu,
    ctx: &NavContext<'a>,
) -> Column<'a, Message> {
    let show_marketplace = (ctx.has_p2p && ctx.marketplace_flags.p2p_on())
        || (ctx.has_vault && ctx.marketplace_flags.buy_sell_on());
    if !show_marketplace {
        return middle;
    }
    middle = middle.push(nav_row(
        "Marketplace",
        Some(NavIcon::Font(shop_icon())),
        matches!(menu, Menu::Marketplace(_)),
        Some(Message::Menu(super::marketplace::marketplace_landing_menu(
            ctx,
        ))),
        false,
        None,
    ));
    if matches!(menu, Menu::Marketplace(_)) {
        for item in marketplace_children(menu, ctx) {
            middle = middle.push(item);
        }
        if let Some(subpages) = super::tertiary::items_for(menu, ctx) {
            for item in subpages {
                middle = middle.push(subitem(menu, item, None));
            }
        }
    }
    middle
}

/// One anchored sidebar, with only its middle group scrolling.
pub fn sidebar<'a>(menu: &Menu, ctx: &NavContext<'a>, state: ShellState) -> Element<'a, Message> {
    let overview = Menu::Cube(CubeSubMenu::Overview);
    let backup = Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Recovery));
    let activity = activity_route(ctx);
    let activity_unavailable = false;
    // A focused row paints 4px beyond its hit bounds. Later selected rows
    // have opaque fills, so they need this clearance to keep the ring visible.
    let mut top: Column<Message> = Column::new().spacing(4).padding([0, 10]);
    top = top
        .push(route(
            "Overview",
            Some(NavIcon::Glyph(glyph::GRID)),
            menu,
            overview,
            false,
        ))
        .push(nav_row(
            "Activity",
            Some(NavIcon::Glyph(glyph::CLOCK)),
            matches!(menu, Menu::Cube(CubeSubMenu::Activity)),
            activity.map(Message::Menu),
            false,
            activity_unavailable.then(|| "No wallet with activity on this network".to_owned()),
        ))
        .push(route(
            "Backup & protection",
            Some(NavIcon::Glyph(glyph::SHIELD_CHECK)),
            menu,
            backup,
            false,
        ));

    // The scroll viewport clips drawing outside its content. Reserve more
    // than the focus ring's 4px outer extent at its first and last actions.
    let mut middle: Column<Message> = Column::new().spacing(4).padding([6, 10]);
    middle = middle.push(section(localized_copy("Wallets")));
    // Settings scoped to a wallet highlights Settings, not the wallet.
    let settings_active = is_settings(menu);
    middle = append_wallet_rows(middle, menu, ctx, settings_active);
    middle = append_marketplace_rows(middle, menu, ctx);

    // No rule above Settings: the foot keeps its inset and Settings its place
    // at the bottom; the middle group takes the 9px the line and its gap used.
    let foot = column![container(nav_row(
        "Settings",
        Some(NavIcon::Glyph(glyph::GEAR)),
        settings_active,
        Some(Message::Menu(Menu::Cube(CubeSubMenu::Settings(
            CubeSettingsOption::General
        )))),
        false,
        None
    ))
    .id("cube-sidebar-settings"),]
    .padding([8, 10]);

    let mut sidebar: Column<Message> = Column::new()
        .push(identity(ctx))
        .width(Length::Fill)
        .height(Length::Fill);
    // The menu covers the rows below it rather than pushing them down.
    if state.switcher_open {
        // Escape belongs to the menu while it is open, so a page underneath
        // that also answers Escape (a payment result) keeps its screen.
        sidebar = sidebar.push(
            Floating::new(container(switcher_menu(ctx, state)).padding([0, 8])).on_escape(
                if state.lock_confirmation {
                    Message::CancelCubeLock
                } else {
                    Message::ToggleCubeSwitcher
                },
            ),
        );
    }
    sidebar = sidebar
        .push(top)
        .push(scrollable(middle).id(MIDDLE_SCROLL_ID).height(Length::Fill))
        .push_maybe(state.backup_attention.map(backup_attention))
        .push(foot);
    // `.side { border-right: 1px solid var(--rule) }`: the rail's one edge,
    // painted over the rail's fill as a CSS border is.
    container(
        row![sidebar, rule::vertical(1).style(theme::rule::quiet),]
            .width(Length::Fill)
            .height(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(theme::container::shell_sidebar)
    .into()
}

/// What the runtime does with one event, for tests that drive the shell
/// without it: overlays (the switcher menu) first, the base only if they
/// leave the event uncaptured, and with no cursor where they cover it.
#[cfg(test)]
pub(crate) fn test_send(
    element: &mut Element<'_, Message>,
    tree: &mut iced::advanced::widget::Tree,
    node: &iced::advanced::layout::Node,
    renderer: &iced::Renderer,
    event: &iced::Event,
    cursor: iced::mouse::Cursor,
    size: iced::Size,
) -> Vec<Message> {
    use iced::advanced::{clipboard::Null, Layout, Shell};
    let mut messages = Vec::new();
    let viewport = iced::Rectangle::with_size(size);
    let mut base_cursor = cursor;
    if let Some(mut overlay) = element.as_widget_mut().overlay(
        tree,
        Layout::new(node),
        renderer,
        &viewport,
        iced::Vector::ZERO,
    ) {
        let overlay = overlay.as_overlay_mut();
        let overlay_node = overlay.layout(renderer, size);
        let mut shell = Shell::new(&mut messages);
        overlay.update(
            event,
            Layout::new(&overlay_node),
            cursor,
            renderer,
            &mut Null,
            &mut shell,
        );
        if shell.is_event_captured() {
            return messages;
        }
        if overlay.mouse_interaction(Layout::new(&overlay_node), cursor, renderer)
            != iced::mouse::Interaction::None
        {
            base_cursor = iced::mouse::Cursor::Unavailable;
        }
    }
    element.as_widget_mut().update(
        tree,
        event,
        Layout::new(node),
        base_cursor,
        renderer,
        &mut Null,
        &mut Shell::new(&mut messages),
        &viewport,
    );
    messages
}

/// Draws the shell and then its overlays on top, as the runtime does.
#[cfg(test)]
pub(crate) fn test_draw(
    element: &mut Element<'_, Message>,
    tree: &mut iced::advanced::widget::Tree,
    node: &iced::advanced::layout::Node,
    renderer: &mut iced::Renderer,
    theme: &theme::Theme,
    size: iced::Size,
) {
    use iced::advanced::{renderer::Style, Layout, Renderer as _};
    let viewport = iced::Rectangle::with_size(size);
    let style = Style {
        text_color: theme.colors.shell.ink,
    };
    element.as_widget().draw(
        tree,
        renderer,
        theme,
        &style,
        Layout::new(node),
        iced::mouse::Cursor::Unavailable,
        &viewport,
    );
    if let Some(mut overlay) = element.as_widget_mut().overlay(
        tree,
        Layout::new(node),
        renderer,
        &viewport,
        iced::Vector::ZERO,
    ) {
        let overlay = overlay.as_overlay_mut();
        let overlay_node = overlay.layout(renderer, size);
        renderer.with_layer(viewport, |renderer| {
            overlay.draw(
                renderer,
                theme,
                &style,
                Layout::new(&overlay_node),
                iced::mouse::Cursor::Unavailable,
            );
        });
    }
}

#[cfg(test)]
mod menu_style_tests {
    use super::*;
    use coincube_ui::theme::design::contrast;

    /// `.menu{border:0}`: the Cube menu keeps its shadow and drops its outline.
    #[test]
    fn the_cube_menu_has_a_shadow_and_no_outline() {
        for theme in [theme::Theme::dark(), theme::Theme::light()] {
            let style = SWITCHER_MENU_STYLE(&theme);
            assert_eq!(style.border.width, 0.0);
            assert!(style.shadow.color.a > 0.0 && style.shadow.blur_radius > 0.0);
        }
    }

    /// Without its outline the menu still stands apart from the sidebar it
    /// covers in the light theme, where the fills are closest, and its rows
    /// stay readable on its fill.
    #[test]
    fn the_cube_menu_reads_over_the_sidebar_in_the_light_theme() {
        let theme = theme::Theme::light();
        let shell = theme.colors.shell;
        let style = SWITCHER_MENU_STYLE(&theme);
        let Some(iced::Background::Color(fill)) = style.background else {
            panic!("the menu has a fill");
        };
        assert_ne!(fill, shell.rail);
        assert!(
            coincube_ui::theme::design::luminance(fill)
                > coincube_ui::theme::design::luminance(shell.rail),
            "the menu is lighter than the rail"
        );
        assert!(contrast(shell.ink, fill) >= 7.0);
        assert!(contrast(shell.muted, fill) >= 4.5);
    }
}

#[cfg(test)]
pub(crate) mod capture_tests;

#[cfg(test)]
mod keyboard_tests;

#[cfg(test)]
mod privacy_eye_tests {
    use super::*;
    use crate::app::settings::preferences::PreferenceChange;

    #[test]
    fn eye_copy_matches_persisted_intent_and_failed_hide_latch() {
        let chrome = |privacy| BalancePrivacyChrome {
            privacy,
            busy: false,
            interactive: true,
        };
        let shown = chrome(BalancePrivacy::Shown);
        assert_eq!(balance_privacy_label(shown), "Hide balances");
        assert_eq!(shown.intent(), Some(PreferenceChange::HideBalances(true)));

        let hidden = chrome(BalancePrivacy::Hidden);
        assert_eq!(balance_privacy_label(hidden), "Show balances");
        assert_eq!(hidden.intent(), Some(PreferenceChange::HideBalances(false)));

        let failed_hide = chrome(BalancePrivacy::HiddenLocally);
        assert_eq!(
            balance_privacy_label(failed_hide),
            "Balances hidden now. Retry Hide"
        );
        assert_eq!(
            failed_hide.intent(),
            Some(PreferenceChange::HideBalances(true))
        );

        let busy = BalancePrivacyChrome {
            busy: true,
            ..shown
        };
        assert_eq!(busy.intent(), None);
    }
}

#[cfg(test)]
mod short_cube_name_tests {
    use super::short_cube_name;

    /// The 16-character cut counts graphemes: an accent typed as a combining
    /// mark, an emoji sequence and a flag stay whole at the boundary.
    #[test]
    fn the_cut_never_splits_a_grapheme() {
        let a15 = "a".repeat(15);
        // "é" as "e" plus a combining acute accent.
        assert_eq!(
            short_cube_name(&format!("{a15}e\u{301}xyz")),
            format!("{a15}e\u{301}…")
        );
        let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
        assert_eq!(
            short_cube_name(&format!("{a15}{family}tail")),
            format!("{a15}{family}…")
        );
        let flag = "\u{1F1F2}\u{1F1FD}";
        assert_eq!(
            short_cube_name(&format!("{a15}{flag}tail")),
            format!("{a15}{flag}…")
        );
        // Exactly 16 graphemes need no cut, however many chars they take.
        assert_eq!(
            short_cube_name(&format!("{a15}{family}")),
            format!("{a15}{family}")
        );
        // Line breaks and other spacing still read as one space each.
        assert_eq!(short_cube_name("Every\nday\tCube"), "Every day Cube");
    }
}

#[cfg(test)]
mod settings_selection_tests {
    use super::*;
    use crate::app::menu::{SettingsOption, SparkSettingsOption};

    /// Settings scoped to Spark or Vault is still Settings: the sidebar
    /// selects Settings there, and the wallet row only on the wallet's pages.
    #[test]
    fn wallet_scoped_settings_count_as_settings() {
        for menu in [
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Connections)),
            Menu::Spark(SparkSubMenu::Settings(Some(
                SparkSettingsOption::LightningAddress,
            ))),
            Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::Node))),
            Menu::Vault(VaultSubMenu::Settings(None)),
        ] {
            assert!(is_settings(&menu), "{:?}", menu);
        }
        for menu in [
            Menu::Spark(SparkSubMenu::Overview),
            Menu::Vault(VaultSubMenu::Overview),
            Menu::Cube(CubeSubMenu::Overview),
        ] {
            assert!(!is_settings(&menu), "{:?}", menu);
        }
    }
}

#[cfg(test)]
mod backup_strip_style_tests {
    use super::*;
    use iced::widget::button::Status;

    /// The backup reminder has no box: no fill and no outline at rest, like
    /// the nav rows. Hover takes the light hover fill, which reads on the
    /// rail in both themes.
    #[test]
    fn backup_reminder_has_no_box_and_a_hover_fill() {
        for (name, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            let rest = backup_attention_style(&theme, Status::Active);
            assert_eq!(rest.border.width, 0.0, "{}", name);
            assert_eq!(rest.background, None, "{}: a fill at rest is a box", name);
            let hover = backup_attention_style(&theme, Status::Hovered);
            assert_eq!(hover.border.width, 0.0, "{}", name);
            assert_eq!(
                hover.background,
                Some(iced::Background::Color(theme.colors.shell.hover)),
                "{}",
                name
            );
        }
    }

    /// The reminder is drawn, not boxed: across the row only the dot and the
    /// glyphs leave the rail, with no panel fill behind the words.
    #[test]
    fn backup_reminder_draws_no_panel_on_the_rail() {
        use crate::app::view::shared::landing::capture::render_pixels;
        for (name, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            let rail = theme.colors.shell.rail;
            let view: Element<'_, Message> = container(backup_attention("No Recovery Kit"))
                .width(Length::Fill)
                .height(Length::Fill)
                .style(|t: &theme::Theme| container::Style {
                    background: Some(t.colors.shell.rail.into()),
                    ..Default::default()
                })
                .into();
            let pixels = render_pixels(view, (FULL_WIDTH as u32, 60), &theme, None);
            // Inside the row (inset 10, inner padding 10), left of the dot,
            // above and below the words, the rail shows through.
            for (x, y) in [(14u32, 3u32), (14, 30), (120, 2), (200, 3), (200, 31)] {
                let drawn = pixels.at(x, y);
                assert!(
                    coincube_ui::theme::design::separation::delta_e(drawn, rail) < 1.0,
                    "{}: ({}, {}) is {:?}, not the rail {:?}",
                    name,
                    x,
                    y,
                    drawn,
                    rail
                );
            }
            // The warn dot is drawn: 10 + 10 + 4 is its centre, half way down
            // the 8 + 17 + 8 row.
            let dot = pixels.at(24, 16);
            assert!(
                coincube_ui::theme::design::separation::delta_e(dot, theme.colors.shell.warn) < 3.0,
                "{}: the dot is {:?}, not the warn {:?}",
                name,
                dot,
                theme.colors.shell.warn
            );
        }
    }

    /// The reminder is one line at the full sidebar width, in English and in
    /// Spanish. At the compact width the label ("No Recovery Kit",
    /// "Sin Kit de recuperación") wraps instead of pushing "Review" ("Revisar")
    /// out of the row (Phase 1 acceptance walk).
    #[tokio::test]
    async fn review_stays_inside_the_strip_in_spanish_at_the_compact_width() {
        use iced::advanced::{
            layout,
            renderer::Headless,
            widget::{Operation, Tree},
            Layout,
        };

        #[derive(Default)]
        struct Texts(Vec<(String, iced::Rectangle)>);
        impl Operation for Texts {
            fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
                operate(self);
            }
            fn text(&mut self, _: Option<&iced::widget::Id>, bounds: iced::Rectangle, value: &str) {
                self.0.push((value.to_owned(), bounds));
            }
        }

        // Measure with the app's own fonts, as the window does; without them
        // the text measures narrower and the overflow does not show.
        for bytes in coincube_ui::font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        let renderer = <iced::Renderer as Headless>::new(
            coincube_ui::font::REGULAR,
            iced::Pixels(14.0),
            Some("tiny-skia"),
        )
        .await
        .expect("software renderer");
        let cases = [
            (
                coincube_ui::locale::Language::English,
                "No Recovery Kit",
                "No Recovery Kit",
                "Review",
            ),
            (
                coincube_ui::locale::Language::Spanish,
                "No Recovery Kit",
                "Sin Kit de recuperación",
                "Revisar",
            ),
            (
                coincube_ui::locale::Language::English,
                "Kit not checked",
                "Kit not checked",
                "Review",
            ),
            (
                coincube_ui::locale::Language::Spanish,
                "Kit not checked",
                "Kit sin comprobar",
                "Revisar",
            ),
        ];
        for (width, (language, source_label, label, review)) in [FULL_WIDTH, COMPACT_WIDTH]
            .iter()
            .copied()
            .flat_map(|width| cases.iter().copied().map(move |case| (width, case)))
        {
            let texts = coincube_ui::locale::render_in(language, || {
                let mut element = backup_attention(source_label);
                let mut tree = Tree::new(element.as_widget());
                let node = element.as_widget_mut().layout(
                    &mut tree,
                    &renderer,
                    &layout::Limits::new(iced::Size::ZERO, iced::Size::new(width, 200.0)),
                );
                let mut texts = Texts::default();
                element.as_widget_mut().operate(
                    &mut tree,
                    Layout::new(&node),
                    &renderer,
                    &mut texts,
                );
                texts.0
            });
            let find = |needle: &str| {
                texts
                    .iter()
                    .find(|(value, _)| value == needle)
                    .unwrap_or_else(|| panic!("{:?} missing from {:?}", needle, texts))
                    .1
            };
            let label = find(label);
            let review_word = review;
            let review = find(review);
            // "Review" never wraps, so a slot narrower than the word means it
            // draws past its box (and the strip). Measure the word on its own.
            let natural = {
                let mut alone: Element<'_, Message> =
                    text(review_word).size(BACKUP_ATTENTION_SIZE).into();
                let mut tree = Tree::new(alone.as_widget());
                alone
                    .as_widget_mut()
                    .layout(
                        &mut tree,
                        &renderer,
                        &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1000.0, 100.0)),
                    )
                    .size()
                    .width
            };
            assert!(
                review.width + 0.5 >= natural,
                "{:?}: Review gets {} of the {} it needs",
                language,
                review.width,
                natural
            );
            // The row's own content edge: the sidebar width less the outer
            // padding (16) and the row's inner padding (10).
            let inner_right = width - 10.0 - 10.0;
            assert!(
                review.x + review.width <= inner_right + 0.5,
                "{:?}: Review ends at {} past the strip's edge {}",
                language,
                review.x + review.width,
                inner_right
            );
            assert!(
                label.x + label.width <= review.x,
                "{:?}: the label overlaps Review",
                language
            );
            // One line: the label is no taller than "Review" beside it.
            let one_line = label.height <= review.height + 0.5;
            eprintln!(
                "backup reminder {:?} at {}: label {}x{}, review {}x{}",
                language, width, label.width, label.height, review.width, review.height
            );
            // At the compact width neither language fits on one line beside
            // "Review"; the label wraps and "Review" stays inside.
            if width == FULL_WIDTH {
                assert!(
                    one_line,
                    "{:?} at {}: the label wraps to {} tall",
                    language, width, label.height
                );
            }
        }
    }
}
