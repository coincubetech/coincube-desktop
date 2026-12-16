//! Import or restore (P-Restore) chrome shared by the Launcher, which owns the
//! Overview and the Cube step, and the opened Cube, which owns the imported
//! wallet's Source, Review, Scan and Done steps. Both draw the same header,
//! path list and stepper, so the user sees one flow across the hand-off.

use coincube_ui::locale::copy as localized_copy;
use iced::{widget::Space, Alignment, Length};

use iced::advanced::widget::Id;

use coincube_ui::{
    component::text::*,
    theme,
    widget::{
        action::Action as FocusableAction, Column, ColumnExt, Container, Element, Row, RowExt,
    },
};

use crate::chain::{ChainId, ChainIdExt};

use super::launcher_coin;

/// The Bitcoin import path. Import sets a PIN only: a passkey can't hold
/// an imported secret. The Cube and its PIN are written first and backed
/// up before the wallet's keys come in.
pub(crate) fn import_steps() -> &'static [&'static str] {
    &["Cube", "Backup", "Source", "Keys", "Review", "Scan", "Done"]
}

fn stepper_row<'a, M: 'a>(steps: &[&'static str], active: usize) -> Row<'a, M> {
    steps.iter().enumerate().fold(
        Row::new().spacing(10).align_y(Alignment::Center),
        |row, (index, label)| {
            let current = index == active;
            let done = index < active;
            let number = step_number(index, current, done);
            let step = Row::new()
                .spacing(13)
                .align_y(Alignment::Center)
                .push(number)
                .push(
                    p2_regular(localized_copy(label))
                        .size(13)
                        .style(move |theme| {
                            if current || done {
                                theme::text::primary(theme)
                            } else {
                                theme::text::secondary(theme)
                            }
                        }),
                );
            if index + 1 < steps.len() {
                row.push(
                    Row::new()
                        .spacing(10)
                        .align_y(Alignment::Center)
                        .push(step)
                        .push(rule(20.0, 1.0)),
                )
            } else {
                row.push(step)
            }
        },
    )
}

/// The step strip (P-Restore `.steps`): 24px numbered circles with the
/// label 13px to their right, joined by 20px rules. The current step is
/// ringed in accent on the selected fill; a completed one is ringed good and
/// shows a check in place of its number; a step ahead is ringed in line ink
/// with a muted label.
pub(crate) fn stepper<'a, M: 'a>(steps: &[&'static str], active: usize) -> Element<'a, M> {
    stepper_row(steps, active).into()
}

/// Same strip as [`stepper`], wrapping onto centred lines when the available
/// width is narrower than the full row (for example Create Vault's 8- or
/// 9-step strip in a narrow window or longer translation). Each step keeps
/// its trailing rule attached so a wrapped line never starts with a bare rule.
pub(crate) fn wrapping_stepper<'a, M: 'a>(steps: &[&'static str], active: usize) -> Element<'a, M> {
    stepper_row(steps, active)
        .wrap()
        .vertical_spacing(10)
        .align_x(iced::alignment::Horizontal::Center)
        .into()
}

fn step_number<'a, M: 'a>(index: usize, current: bool, done: bool) -> Container<'a, M> {
    let mark: Element<'a, M> = if done {
        coincube_ui::icon::check_icon()
            .size(12)
            .style(|theme: &theme::Theme| iced::widget::text::Style {
                color: Some(theme.colors.shell.good),
            })
            .into()
    } else {
        p2_regular((index + 1).to_string())
            .size(12)
            .style(move |theme| {
                if current {
                    theme::text::primary(theme)
                } else {
                    theme::text::secondary(theme)
                }
            })
            .into()
    };
    Container::new(mark)
        .width(Length::Fixed(24.0))
        .height(Length::Fixed(24.0))
        .center_x(Length::Fixed(24.0))
        .center_y(Length::Fixed(24.0))
        .style(move |theme: &theme::Theme| iced::widget::container::Style {
            background: current.then_some(iced::Background::Color(theme.colors.shell.selected)),
            border: iced::Border {
                color: if current {
                    theme.colors.shell.accent
                } else if done {
                    theme.colors.shell.good
                } else {
                    theme.colors.shell.line
                },
                width: 1.0,
                radius: 12.0.into(),
            },
            ..Default::default()
        })
}

/// The step rail: the strip in a 52px band over a full-width rule.
pub(crate) fn step_rail<'a, M: 'a>(steps: &[&'static str], active: usize) -> Element<'a, M> {
    Column::new()
        .push(
            Container::new(stepper(steps, active))
                .height(Length::Fixed(RAIL_HEIGHT))
                .center_y(Length::Fixed(RAIL_HEIGHT))
                .padding([0, 28])
                .width(Length::Fill),
        )
        .push(full_rule())
        .into()
}

/// The sheet header's height (`.shead`).
pub(crate) const HEADER_HEIGHT: f32 = 72.0;
/// The step rail's band height.
pub(crate) const RAIL_HEIGHT: f32 = 52.0;

/// The sheet surface (`.sheet`): panel fill, 1px line, 12px radius, the
/// same as the Connect and App preferences sheets.
pub(crate) fn sheet_style(theme: &theme::Theme) -> iced::widget::container::Style {
    let shell = &theme.colors.shell;
    iced::widget::container::Style {
        background: Some(iced::Background::Color(shell.panel)),
        border: iced::Border {
            color: shell.line,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

/// A network's tag beside its name: test networks carry their own name,
/// as the Launcher's chips do.
fn network_tag<'a, M: 'a>(chain: ChainId) -> Option<Element<'a, M>> {
    launcher_coin::is_test_network(chain).then(|| {
        Container::new(p2_regular(chain.label()).size(12))
            .padding([2, 6])
            .style(|theme: &theme::Theme| iced::widget::container::Style {
                border: iced::Border {
                    color: theme.colors.shell.muted,
                    width: 1.0,
                    radius: 4.0.into(),
                },
                ..Default::default()
            })
            .into()
    })
}

/// The header's network control: coin mark, network name, test tag and,
/// when it opens the network menu, a chevron. `toggle` is None once the
/// network is fixed, and the control is then a static chip.
pub(crate) fn network_control<'a, M: Clone + 'static>(
    chain: ChainId,
    light: bool,
    toggle: Option<M>,
    open: bool,
    focus: impl FnOnce(Id) -> M,
) -> Element<'a, M> {
    if toggle.is_none() {
        return network_chip(chain, light);
    }
    let chip = chip_row(chain, light).push(
        iced::widget::Svg::new(iced::widget::svg::Handle::from_memory(CHEVRON.as_bytes()))
            .width(Length::Fixed(14.0))
            .height(Length::Fixed(14.0))
            .style(|theme: &theme::Theme, _| iced::widget::svg::Style {
                color: Some(theme.colors.shell.muted),
            }),
    );
    FocusableAction::new(Id::new(NETWORK_CONTROL_ID), chip, focus)
        .padding([6, 10])
        // A dropdown in content (`.mx-chip`): the ink outline, and the light
        // fill while hovered or while its menu is open.
        .style(move |theme: &theme::Theme, status| {
            theme::design::button::outline(
                theme,
                status,
                if open {
                    theme::design::button::OutlineState::Open
                } else {
                    theme::design::button::OutlineState::Rest
                },
            )
        })
        .on_press_maybe(toggle)
        .into()
}

fn chip_row<'a, M: 'a>(chain: ChainId, light: bool) -> Row<'a, M> {
    Row::new()
        .spacing(8)
        .align_y(Alignment::Center)
        .push(coin(chain, light, 16.0))
        .push(p2_regular(crate::chain::canonical_network_name(chain)))
        .push_maybe(network_tag(chain))
}

/// The network control once the network is fixed: a static chip.
pub(crate) fn network_chip<'a, M: 'a>(chain: ChainId, light: bool) -> Element<'a, M> {
    Container::new(chip_row(chain, light))
        .padding([6, 0])
        .into()
}

/// The header's network control.
pub(crate) const NETWORK_CONTROL_ID: &str = "tenshu.wizard:network";
const CHEVRON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M7 10l5 5 5-5"/></svg>"##;

fn close_content<'a, M: 'a>() -> Element<'a, M> {
    Container::new(
        Row::new()
            .push(
                coincube_ui::icon::cross_icon()
                    .size(14)
                    .style(theme::design::text::ink),
            )
            .push(coincube_ui::component::design::text::label(localized_copy(
                "Close",
            )))
            .spacing(6)
            .align_y(Alignment::Center),
    )
    .center_y(Length::Fill)
    .into()
}

fn close_style(
    theme: &theme::Theme,
    status: iced::widget::button::Status,
) -> iced::widget::button::Style {
    theme::design::button::action(
        theme,
        status,
        theme::design::button::ActionKind::Secondary,
        theme::design::button::ActionShape::Compact,
    )
}

/// The sheet's Close, styled like the Connect and App preferences sheets'.
pub(crate) fn close_button<'a, M: Clone + 'static>(
    id: &'static str,
    on_press: Option<M>,
    focus: impl FnOnce(Id) -> M,
) -> Element<'a, M> {
    FocusableAction::new(Id::new(id), close_content(), focus)
        .height(Length::Fixed(36.0))
        .padding([0, 12])
        .style(close_style)
        .on_press_maybe(on_press)
        .into()
}

/// Close for screens with no focus routing (the installer, an open Cube).
pub(crate) fn close_plain<'a, M: Clone + 'a>(on_press: Option<M>) -> Element<'a, M> {
    iced::widget::Button::new(close_content())
        .height(Length::Fixed(36.0))
        .padding([0, 12])
        .style(close_style)
        .on_press_maybe(on_press)
        .into()
}

/// A path list row with no action of its own: the installer and an open
/// Cube show where the user is, not a way to leave the path.
pub(crate) fn nav_label<'a, M: Clone + 'a>(label: &'static str, current: bool) -> Element<'a, M> {
    iced::widget::Button::new(p2_regular(label))
        .width(Length::Fill)
        .padding([10, 12])
        .style(nav_style(current))
        .into()
}

/// A path list row for screens with no focus routing (the installer):
/// pressed, it leaves for that path; without a message it only shows it.
pub(crate) fn nav_action<'a, M: Clone + 'a>(
    label: &'static str,
    current: bool,
    on_press: Option<M>,
) -> Element<'a, M> {
    iced::widget::Button::new(p2_regular(label))
        .width(Length::Fill)
        .padding([10, 12])
        .style(nav_style(current))
        .on_press_maybe(on_press)
        .into()
}

/// The 64px bar with the brand, and on a test network the test-network tag
/// beside the wordmark (S1), for screens drawn without the Cube's top bar.
pub(crate) fn brand_bar<'a, M: 'a>(chain: ChainId) -> Element<'a, M> {
    let bar = Container::new(
        Row::new()
            .spacing(8)
            .align_y(Alignment::Center)
            .push(coincube_ui::icon::cube_outline_icon())
            .push(coincube_ui::image::coincube_wordmark(15.0))
            .push_maybe(
                crate::chain::test_network_tag(chain)
                    .map(|tag| Container::new(tag).padding(iced::Padding::ZERO.left(8))),
            ),
    )
    .center_y(Length::Fixed(64.0))
    .padding([0, 24])
    .width(Length::Fill)
    .style(theme::container::shell_sidebar);
    // The quiet rule under the bar, as under the Cube's and the Launcher's.
    Column::new()
        .push(bar)
        .push(coincube_ui::component::design::top_bar::rule())
        .into()
}

/// The wizard sheet over a plain backdrop, for screens with no Launcher
/// behind them (the installer's restores, an open Cube's import): the same
/// dimmed modal presentation, under a bar with the brand.
pub(crate) fn standalone<'a, M: 'a>(chain: ChainId, sheet: Element<'a, M>) -> Element<'a, M> {
    let bar = brand_bar(chain);
    let backdrop = Container::new(
        Column::new()
            .width(Length::Fill)
            .height(Length::Fill)
            .push(bar)
            .push(Space::new().width(Length::Fill).height(Length::Fill)),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(theme::container::background);
    crate::gui::compose_overlay(backdrop.into(), sheet, true)
}

/// The sheet header: title, a divider and the network control, then Close.
pub(crate) fn sheet_header<'a, M: 'a>(
    title: &'static str,
    network: Element<'a, M>,
    close: Element<'a, M>,
) -> Element<'a, M> {
    Container::new(
        Row::new()
            .align_y(Alignment::Center)
            .spacing(16)
            .push(title_text(title))
            .push(rule(1.0, 20.0))
            .push(network)
            .push(Space::new().width(Length::Fill))
            .push(close),
    )
    .height(Length::Fixed(HEADER_HEIGHT))
    .center_y(Length::Fixed(HEADER_HEIGHT))
    .padding(iced::Padding {
        left: 28.0,
        right: 24.0,
        ..iced::Padding::ZERO
    })
    .width(Length::Fill)
    .into()
}

fn title_text<'a>(title: &'static str) -> iced::widget::Text<'a, theme::Theme> {
    iced::widget::text(title)
        .size(20)
        .font(coincube_ui::font::SEMIBOLD)
}

/// The network menu, dropped under the header's network control: an
/// undrawn copy of the title and divider puts it under the chip. It opens
/// over the sheet, whose fill it shares, so it keeps its line border beside
/// the shadow (`P-Restore` `.menu`; a box never sits on its own fill unseen).
pub(crate) fn network_menu<'a, M: 'a>(title: &'static str, rows: Element<'a, M>) -> Element<'a, M> {
    let menu = Container::new(rows)
        .width(Length::Fixed(340.0))
        .padding(6)
        .style(|theme: &theme::Theme| iced::widget::container::Style {
            background: Some(iced::Background::Color(theme.colors.shell.panel)),
            border: iced::Border {
                color: theme.colors.shell.line,
                width: 1.0,
                radius: 10.0.into(),
            },
            shadow: iced::Shadow {
                color: iced::Color::from_rgba(0.0, 0.0, 0.0, 0.35),
                offset: iced::Vector::new(0.0, 18.0),
                blur_radius: 40.0,
            },
            ..Default::default()
        });
    Column::new()
        .push(Space::new().height(Length::Fixed(HEADER_HEIGHT - 12.0)))
        .push(
            Row::new()
                .spacing(16)
                .padding(iced::Padding {
                    left: 28.0,
                    ..iced::Padding::ZERO
                })
                .push(
                    title_text(title).style(|_: &theme::Theme| iced::widget::text::Style {
                        color: Some(iced::Color::TRANSPARENT),
                    }),
                )
                .push(Space::new().width(Length::Fixed(1.0)))
                .push(menu),
        )
        .into()
}

/// A network menu heading ("Live networks", "Test networks").
pub(crate) fn menu_heading<'a, M: 'a>(label: &'a str) -> Element<'a, M> {
    Container::new(p2_regular(label).size(12).style(theme::text::secondary))
        .padding([8, 10])
        .into()
}

/// A wizard step's region: the step rail, the scrolled body and the footer
/// actions, each above a rule.
pub(crate) fn region<'a, M: 'a>(
    rail: Option<Element<'a, M>>,
    body: Element<'a, M>,
    footer: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let mut column = Column::new()
        .width(Length::Fill)
        .height(Length::Fill)
        .push_maybe(rail)
        .push(body);
    if let Some(footer) = footer {
        column = column
            .push(full_rule())
            .push(Container::new(footer).padding([14, 28]).width(Length::Fill));
    }
    column.into()
}

/// The path list beside a path's region, split by a line-coloured rule.
pub(crate) fn with_nav<'a, M: 'a>(nav: Element<'a, M>, region: Element<'a, M>) -> Element<'a, M> {
    Row::new()
        .height(Length::Fill)
        .push(nav)
        .push(
            Container::new(Space::new())
                .width(Length::Fixed(1.0))
                .height(Length::Fill)
                .style(|theme: &theme::Theme| iced::widget::container::Style {
                    background: Some(iced::Background::Color(theme.colors.shell.line)),
                    ..Default::default()
                }),
        )
        .push(region)
        .into()
}

/// The wizard sheet: its header over the content, with the network menu
/// (when open) layered on top. A press outside the open menu closes it.
pub(crate) fn sheet<'a, M: Clone + 'a>(
    header: Element<'a, M>,
    content: Element<'a, M>,
    menu: Option<(Element<'a, M>, M)>,
) -> Element<'a, M> {
    let surface = Container::new(
        Column::new()
            .width(Length::Fill)
            .height(Length::Fill)
            .push(header)
            .push(full_rule())
            .push(content),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(sheet_style);
    let stack = iced::widget::Stack::new()
        .width(Length::Fill)
        .height(Length::Fill)
        .push(surface);
    match menu {
        Some((menu, close)) => stack
            .push(
                iced::widget::mouse_area(Space::new().width(Length::Fill).height(Length::Fill))
                    .on_press(close),
            )
            .push(menu)
            .into(),
        None => stack.into(),
    }
}

/// The Done mark (`.mvok`): a plain check in the good tone on a 64px disc
/// of the hover fill, centred over the title. Desktop V3 draws no artwork.
pub(crate) fn done_mark<'a, M: 'a>() -> Element<'a, M> {
    const SIDE: f32 = 64.0;
    let check = coincube_ui::icon::check_icon()
        .size(30)
        .style(|theme: &theme::Theme| iced::widget::text::Style {
            color: Some(theme.colors.shell.good),
        });
    let disc = Container::new(check)
        .width(Length::Fixed(SIDE))
        .height(Length::Fixed(SIDE))
        .center_x(Length::Fixed(SIDE))
        .center_y(Length::Fixed(SIDE))
        .style(|theme: &theme::Theme| iced::widget::container::Style {
            background: Some(iced::Background::Color(theme.colors.shell.hover)),
            border: iced::Border {
                radius: (SIDE / 2.0).into(),
                ..Default::default()
            },
            ..Default::default()
        });
    Container::new(disc).center_x(Length::Fill).into()
}

/// The network's coin mark.
pub(crate) fn coin<'a, M: 'a>(chain: ChainId, light: bool, size: f32) -> Element<'a, M> {
    iced::widget::Svg::new(iced::widget::svg::Handle::from_memory(
        launcher_coin::widget_source(chain, size, 1.0, light).into_bytes(),
    ))
    .width(Length::Fixed(size))
    .height(Length::Fixed(size))
    .into()
}

/// A line-coloured bar: a rule when wide, a divider when tall.
pub(crate) fn rule<'a, M: 'a>(width: f32, height: f32) -> Container<'a, M> {
    Container::new(Space::new())
        .width(Length::Fixed(width))
        .height(Length::Fixed(height))
        .style(|theme: &theme::Theme| iced::widget::container::Style {
            background: Some(iced::Background::Color(theme.colors.shell.line)),
            ..Default::default()
        })
}

/// The path list's width and padding.
pub(crate) fn nav<'a, M: 'a>() -> Column<'a, M> {
    Column::new()
        .spacing(4)
        .padding([16, 12])
        .width(Length::Fixed(220.0))
}

/// A path list row's style: the current path sits on the selected fill.
pub(crate) fn nav_style(
    current: bool,
) -> impl Fn(&theme::Theme, iced::widget::button::Status) -> iced::widget::button::Style {
    move |theme, status| {
        let mut style = theme::button::transparent(
            theme,
            if current {
                iced::widget::button::Status::Active
            } else {
                status
            },
        );
        if current {
            style.background = Some(iced::Background::Color(theme.colors.shell.selected));
            style.text_color = theme.colors.shell.ink;
        }
        style
    }
}

/// An Overview row's style: no fill and no outline at rest, the hover fill
/// under the pointer, on a 10px corner.
pub(crate) fn hub_row_style(
    theme: &theme::Theme,
    status: iced::widget::button::Status,
) -> iced::widget::button::Style {
    use iced::widget::button::Status;
    iced::widget::button::Style {
        background: matches!(status, Status::Hovered | Status::Pressed)
            .then_some(iced::Background::Color(theme.colors.shell.hover)),
        text_color: theme.colors.shell.ink,
        border: iced::Border {
            radius: 10.0.into(),
            ..Default::default()
        },
        ..Default::default()
    }
}

/// The tone of a note's icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoteTone {
    Plain,
    Warn,
    Bad,
}

/// A note (`.note`): a filled box with no outline, and an icon in the
/// tone's colour. With `titled`, the message's first sentence is the note's
/// title and the rest its detail, as the design's alerts read.
pub(crate) fn note<'a, M: 'a>(tone: NoteTone, message: String, titled: bool) -> Element<'a, M> {
    let glyph = match tone {
        NoteTone::Plain => coincube_ui::icon::tooltip_icon(),
        NoteTone::Warn => coincube_ui::icon::exclamation_circle_icon(),
        NoteTone::Bad => coincube_ui::icon::x_circle_icon(),
    }
    .size(16)
    .style(move |theme: &theme::Theme| iced::widget::text::Style {
        color: Some(match tone {
            NoteTone::Plain => theme.colors.shell.muted,
            NoteTone::Warn => theme.colors.shell.warn,
            NoteTone::Bad => theme.colors.shell.bad,
        }),
    });
    let text = match message.split_once(". ").filter(|_| titled) {
        Some((title, detail)) => Column::new()
            .spacing(2)
            .push(coincube_ui::component::text::p2_bold(format!("{title}.")))
            .push(p2_regular(detail.to_owned()).style(theme::text::secondary)),
        None => Column::new().push(p2_regular(message).style(if titled {
            theme::text::primary
        } else {
            theme::text::secondary
        })),
    };
    Container::new(
        Row::new()
            .spacing(10)
            .align_y(Alignment::Start)
            .push(glyph)
            .push(text.width(Length::Fill)),
    )
    .padding([11, 13])
    .width(Length::Fill)
    // Inside the panel-filled sheet: the page fill sets it apart (R4).
    .style(theme::card::inset)
    .into()
}

/// A Recovery Kit file's card (`.file`): its name, what it holds, and the
/// way to pick another.
pub(crate) fn kit_file_card<'a, M: 'a>(
    name: String,
    meta: Option<String>,
    action: Option<Element<'a, M>>,
) -> Element<'a, M> {
    let tile = Container::new(
        coincube_ui::component::text::caption("KIT").font(coincube_ui::font::SEMIBOLD),
    )
    .width(Length::Fixed(38.0))
    .height(Length::Fixed(40.0))
    .center_x(Length::Fixed(38.0))
    .center_y(Length::Fixed(40.0))
    .style(|theme: &theme::Theme| iced::widget::container::Style {
        background: Some(iced::Background::Color(theme.colors.shell.panel)),
        text_color: Some(theme.colors.shell.muted),
        border: iced::Border {
            radius: 6.0.into(),
            ..Default::default()
        },
        ..Default::default()
    });
    Container::new(
        Row::new()
            .spacing(12)
            .align_y(Alignment::Center)
            .push(tile)
            .push(
                Column::new()
                    .spacing(3)
                    .width(Length::Fill)
                    .push(coincube_ui::component::text::p2_medium(name))
                    .push(meta.map(|meta| {
                        coincube_ui::component::text::caption(meta).style(theme::text::secondary)
                    })),
            )
            .push(action),
    )
    .padding([12, 14])
    .width(Length::Fill)
    .style(theme::card::inset)
    .into()
}

/// A Connect network name as the app shows it, or the name itself when
/// this build does not know the network.
pub(crate) fn network_label(api: &str) -> String {
    ChainId::from_api_str(api).map_or_else(|| api.to_owned(), |chain| chain.label().to_owned())
}

/// What a kit file says it holds, for its card: "Master seed and wallet
/// descriptor · Bitcoin · Dec 02, 2026". Read from the plain header, so a
/// claim until the password opens the kit. The header says whether the kit
/// has a wallet part, not whether that part is a Vault or an imported
/// wallet, so the card names neither. A date that does not read is left
/// out, with its separator.
pub(crate) fn kit_file_meta(header: &crate::services::recovery::KitFileHeader) -> String {
    let holds = if header.includes_wallet_descriptor {
        localized_copy("Master seed and wallet descriptor")
    } else {
        localized_copy("Master seed only")
    };
    let date = chrono::DateTime::parse_from_rfc3339(&header.created_at)
        .ok()
        .map(|made| {
            let local = made.with_timezone(&chrono::Local);
            local
                .format(&coincube_ui::locale::date_pattern("%b %d, %Y", &local))
                .to_string()
        });
    vec![
        Some(holds.to_owned()),
        Some(network_label(&header.network)),
        date,
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ")
}

/// A full-width horizontal rule.
pub(crate) fn full_rule<'a, M: 'a>() -> Element<'a, M> {
    Container::new(Space::new())
        .width(Length::Fill)
        .height(Length::Fixed(1.0))
        .style(|theme: &theme::Theme| iced::widget::container::Style {
            background: Some(iced::Background::Color(theme.colors.shell.line)),
            ..Default::default()
        })
        .into()
}

/// The bounds of the first text equal to `needle` in a view laid out at
/// 1440×900.
#[cfg(test)]
pub(crate) async fn rendered_bounds<M>(
    element: Element<'_, M>,
    needle: &str,
) -> Option<iced::Rectangle> {
    use iced::advanced::{
        layout,
        renderer::Headless,
        widget::{Id, Operation, Tree},
        Layout,
    };

    struct Find<'n>(&'n str, Option<iced::Rectangle>);
    impl Operation for Find<'_> {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
        fn text(&mut self, _: Option<&Id>, bounds: iced::Rectangle, text: &str) {
            if self.1.is_none() && text == self.0 {
                self.1 = Some(bounds);
            }
        }
    }
    for bytes in coincube_ui::font::load() {
        iced::advanced::graphics::text::font_system()
            .write()
            .unwrap()
            .load_font(bytes);
    }
    let renderer = <iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        iced::Pixels(16.0),
        Some("tiny-skia"),
    )
    .await
    .expect("software renderer");
    let mut element = element;
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1440.0, 900.0)),
    );
    let mut find = Find(needle, None);
    element
        .as_widget_mut()
        .operate(&mut tree, Layout::new(&node), &renderer, &mut find);
    find.1
}

/// A view's layout in a `width`×`height` window, for tests that measure
/// where its parts land.
#[cfg(test)]
pub(crate) async fn layout_at<M>(
    element: Element<'_, M>,
    width: f32,
    height: f32,
) -> iced::advanced::layout::Node {
    use iced::advanced::{layout, renderer::Headless, widget::Tree};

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
    let mut element = element;
    let mut tree = Tree::new(element.as_widget());
    element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(iced::Size::ZERO, iced::Size::new(width, height)),
    )
}

/// Every text a view lays out at 1440×900, in tree order.
#[cfg(test)]
pub(crate) async fn rendered_labels<M>(element: Element<'_, M>) -> Vec<String> {
    use iced::advanced::{
        layout,
        renderer::Headless,
        widget::{Id, Operation, Tree},
        Layout,
    };

    #[derive(Default)]
    struct Labels(Vec<String>);
    impl Operation for Labels {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
        fn text(&mut self, _: Option<&Id>, _: iced::Rectangle, text: &str) {
            self.0.push(text.to_owned());
        }
    }
    let renderer = <iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        iced::Pixels(14.0),
        Some("tiny-skia"),
    )
    .await
    .expect("software renderer");
    let mut element = element;
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1440.0, 900.0)),
    );
    let mut labels = Labels::default();
    element
        .as_widget_mut()
        .operate(&mut tree, Layout::new(&node), &renderer, &mut labels);
    labels.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::view::shared::landing::capture;

    #[derive(Debug, Clone)]
    enum Probe {
        Toggle,
        Focus,
    }

    fn near(a: iced::Color, b: iced::Color) -> bool {
        (a.r - b.r).abs() < 0.05 && (a.g - b.g).abs() < 0.05 && (a.b - b.b).abs() < 0.05
    }

    /// Drawn: the wizards' network dropdown is a content button with a 1px ink
    /// edge, closed or open, in both themes; open, it keeps the light fill.
    #[test]
    fn network_dropdown_draws_an_ink_edge() {
        for (light, theme) in [(false, theme::Theme::dark()), (true, theme::Theme::light())] {
            let shell = theme.colors.shell;
            for open in [false, true] {
                let control: Element<'_, Probe> = iced::widget::Container::new(network_control(
                    ChainId::Bitcoin,
                    light,
                    Some(Probe::Toggle),
                    open,
                    |_| Probe::Focus,
                ))
                .padding(12)
                .into();
                let pixels = capture::render_pixels(control, (420, 80), &theme, None);
                let b = pixels.bounds(&Id::new(NETWORK_CONTROL_ID));
                let (x, y) = (b.x as u32, (b.y + b.height / 2.0) as u32);
                assert!(
                    near(pixels.at(x, y), shell.ink),
                    "light {} open {}: edge {:?}",
                    light,
                    open,
                    pixels.at(x, y)
                );
                let inside = pixels.at(x + 4, y);
                let fill = if open {
                    theme::design::over(shell.panel, shell.hover)
                } else {
                    shell.panel
                };
                assert!(
                    near(inside, fill),
                    "light {} open {}: inside {:?}, want {:?}",
                    light,
                    open,
                    inside,
                    fill
                );
            }
        }
    }
}
