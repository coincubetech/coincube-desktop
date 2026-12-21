//! The Quantum readiness group of Vault › Settings › Wallet & signers
//! (CDSK-54). It draws a [`Panel`] the state computed; it decides nothing.
//! The settings view calls it only when the panel exists, which is only when
//! `QUANTUM_HARDENING_ENABLED` is on.

use coincube_ui::component::design;
use coincube_ui::locale::copy as localized_copy;
use coincube_ui::theme::design::control;
use coincube_ui::widget::{Column, ColumnExt, Container, Element, Row};
use iced::widget::Space;
use iced::{Alignment, Length};

use crate::app::state::vault::quantum_readiness::{Migration, Panel, PanelAction, PanelRow};
use crate::app::view::message::Message;
use crate::app::view::settings::page;

pub const QUANTUM_SWEEP_ID: &str = "tenshu.settings.vault.quantum.sweep";
pub const QUANTUM_COINS_ID: &str = "tenshu.settings.vault.quantum.coins";
pub const QUANTUM_NODE_ID: &str = "tenshu.settings.vault.quantum.node";
pub const QUANTUM_RETRY_ID: &str = "tenshu.settings.vault.quantum.retry";
pub const QUANTUM_MIGRATE_ID: &str = "tenshu.settings.vault.quantum.migrate";

fn action_id(action: &PanelAction) -> &'static str {
    match action {
        PanelAction::Sweep(_) => QUANTUM_SWEEP_ID,
        PanelAction::ShowInCoins => QUANTUM_COINS_ID,
        PanelAction::OpenNodeSettings => QUANTUM_NODE_ID,
        PanelAction::Retry => QUANTUM_RETRY_ID,
        PanelAction::CreateP2wshVault => QUANTUM_MIGRATE_ID,
    }
}

/// One action: orange for the state's primary, a link for Show in Coins, a
/// row button otherwise.
fn action<'a>(action: &PanelAction) -> Element<'a, Message> {
    let id = action_id(action);
    match action {
        PanelAction::ShowInCoins => page::link(id, action.label(), action.message()),
        _ if action.is_primary() => page::primary(id, action.label(), Some(action.message())),
        _ => page::button(id, action.label(), Some(action.message())),
    }
}

fn row<'a>(row: PanelRow, narrow: bool) -> Element<'a, Message> {
    let PanelRow {
        label,
        tag,
        description,
        value,
        status,
        status_text,
        action: row_action,
    } = row;
    let mut built = page::row(label);
    if let Some(tag) = tag {
        built = built.scope_tag(tag);
    }
    if let Some(description) = description {
        built = built.description(description);
    }
    let top = value.is_some() || row_action.is_some();
    let mut controls = Column::new().spacing(6).align_x(if narrow {
        Alignment::Start
    } else {
        Alignment::End
    });
    if let Some(value) = value {
        controls = controls.push(
            iced::widget::text(value)
                .size(15)
                .font(coincube_ui::font::SEMIBOLD),
        );
    }
    controls = controls.push(page::status(status, status_text));
    if let Some(a) = row_action {
        controls = controls.push(action(&a));
    }
    if narrow {
        built.line(Container::new(controls).padding([6, 0])).into()
    } else if top {
        built.top().control(controls).into()
    } else {
        built.control(controls).into()
    }
}

/// The Taproot lead: the plan's title, why, the move and three steps.
fn migration<'a>(migration: Migration, narrow: bool) -> Element<'a, Message> {
    let Migration {
        title,
        detail,
        steps,
        action: migrate,
    } = migration;
    let steps: Vec<Element<'a, Message>> = steps
        .iter()
        .copied()
        .enumerate()
        .map(|(i, (step, why))| {
            Row::new()
                .spacing(8)
                .width(if narrow {
                    Length::Fill
                } else {
                    Length::FillPortion(1)
                })
                .push(
                    Container::new(design::caption((i + 1).to_string()))
                        .width(Length::Fixed(22.0))
                        .height(Length::Fixed(22.0))
                        .center_x(Length::Fixed(22.0))
                        .center_y(Length::Fixed(22.0))
                        .style(control::tag),
                )
                .push(
                    Column::new()
                        .width(Length::Fill)
                        .push(
                            iced::widget::text(step)
                                .size(13)
                                .font(coincube_ui::font::MEDIUM),
                        )
                        .push(page::muted(why)),
                )
                .into()
        })
        .collect();
    let steps: Element<'a, Message> = if narrow {
        Column::with_children(steps).spacing(12).into()
    } else {
        Row::with_children(steps).spacing(12).into()
    };
    let mut lead = Column::new().width(Length::Fill).push(page::lead(
        page::Status::Warn,
        localized_copy("Legacy Taproot Vault"),
        title,
        detail,
        if narrow {
            Space::new().into()
        } else {
            action(&migrate)
        },
    ));
    if narrow {
        lead = lead.push(Container::new(action(&migrate)).padding([12, 0]));
    }
    lead.push(Container::new(steps).padding([12, 0]))
        .push(page::rule())
        .into()
}

/// Four placeholder rows the height of the real ones, so nothing jumps
/// when the values land.
fn skeleton<'a>(narrow: bool) -> Element<'a, Message> {
    let bar = |width: Length| {
        Container::new(Space::new())
            .width(width)
            .height(Length::Fixed(10.0))
            .style(control::divider)
    };
    page::rows((0..4u16).map(|i| {
        let labels = Column::new()
            .spacing(8)
            .width(Length::Fill)
            .push(bar(Length::FillPortion(3 + i)))
            .push(bar(Length::FillPortion(6 + i)));
        let content: Element<'a, Message> = if narrow {
            labels.push(bar(Length::Fixed(120.0))).into()
        } else {
            Row::new()
                .spacing(32)
                .align_y(Alignment::Center)
                .push(labels)
                .push(bar(Length::Fixed(120.0)))
                .into()
        };
        let height = Length::Fixed(if narrow { 74.0 } else { 56.0 });
        Column::new()
            .push(
                Container::new(content)
                    .padding([12, 0])
                    .height(height)
                    .center_y(height),
            )
            .push(page::rule())
            .into()
    }))
}

fn error_notice<'a>(panel: &Panel) -> Option<Element<'a, Message>> {
    use coincube_ui::component::notice::notice;
    use coincube_ui::theme::notification::ToastTone;
    let error = panel.error.as_ref()?;
    Some(
        Column::new()
            .push(Space::new().height(Length::Fixed(12.0)))
            .push(
                notice(ToastTone::Error, error.title)
                    .detail(error.detail)
                    .reference(error.reference)
                    .action(error.action.label(), error.action.message()),
            )
            .into(),
    )
}

/// The group, as a settings group 32px below what precedes it.
pub fn group<'a>(panel: Panel) -> Element<'a, Message> {
    iced::widget::responsive(move |size| group_at_width(panel.clone(), size.width <= 540.0)).into()
}

fn group_at_width<'a>(panel: Panel, narrow: bool) -> Element<'a, Message> {
    let mut body = Column::new().width(Length::Fill);
    if let Some(error) = error_notice(&panel) {
        body = body
            .push(error)
            .push(Space::new().height(Length::Fixed(12.0)));
    }
    let Panel {
        title,
        intro,
        loading,
        migration: lead,
        rows,
        caption,
        ..
    } = panel;
    if let Some(lead) = lead {
        body = body.push(migration(lead, narrow));
    }
    body = if loading {
        body.push(skeleton(narrow))
    } else {
        body.push(page::rows(rows.into_iter().map(|r| row(r, narrow))))
    };
    if let Some(caption) = caption {
        body = if narrow {
            body.push(Container::new(design::caption(caption)).padding([8, 0]))
        } else {
            body.push(page::caption(caption))
        };
    }
    if loading {
        // `aria-busy`: the heading says it is checking.
        let content = Column::new()
            .width(Length::Fill)
            .push_maybe(intro.map(|intro| {
                Column::new()
                    .push(page::muted(intro))
                    .push(Space::new().height(Length::Fixed(12.0)))
            }))
            .push(body);
        return page::group_with_action(
            title,
            page::status(page::Status::Busy, localized_copy("Checking…")),
            content,
        );
    }
    page::group(title, intro.map(Into::into), body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::state::vault::quantum_readiness::{
        build_panel, Fetch, OffChainScope, ScriptKind,
    };
    use crate::app::view::shared::landing::capture;
    use coincube_ui::theme::Theme;

    fn draw(panel: Panel) -> capture::Inspection {
        capture::inspect(
            "quantum-readiness",
            group(panel),
            (1440, 900),
            "dark",
            Theme::dark(),
        )
    }

    #[test]
    fn quantum_readiness_view_draws_each_state() {
        let loading = draw(build_panel(
            ScriptKind::P2wsh,
            OffChainScope::default(),
            &Fetch::Loading,
        ));
        assert!(loading.contains("Quantum readiness"));
        assert!(loading.contains("Checking…"));
        assert!(
            !loading.contains("Script type"),
            "the skeleton replaces the rows"
        );

        let failed = draw(build_panel(
            ScriptKind::P2wsh,
            OffChainScope {
                mobile_signing: true,
                ..OffChainScope::default()
            },
            &Fetch::Failed,
        ));
        for needle in [
            "Couldn't check this Vault's coins",
            "CC-DMN-RPC",
            "Try again",
            "P2WSH",
            "Not checked",
            "Classical ECIES — PQ upgrade planned",
        ] {
            assert!(failed.contains(needle), "{}", needle);
        }

        let taproot = draw(build_panel(
            ScriptKind::Taproot,
            OffChainScope::default(),
            &Fetch::Failed,
        ));
        for needle in [
            "Move to a P2WSH Vault to hide your keys",
            "Create a P2WSH Vault…",
            "Create the new Vault",
            "Send your coins to it",
            "Keep this Vault for history",
            "Taproot",
        ] {
            assert!(taproot.contains(needle), "{}", needle);
        }
        for inspection in [&loading, &failed, &taproot] {
            assert!(!inspection.contains("Keychain"));
            assert!(!inspection
                .text
                .iter()
                .any(|(t, _)| t.to_lowercase().contains("quantum-proof")));
        }
    }

    #[test]
    fn quantum_readiness_rows_stack_in_narrow_windows_in_both_themes() {
        for theme in [Theme::dark(), Theme::light()] {
            let shown = capture::inspect_filled(
                "quantum-narrow",
                group(build_panel(
                    ScriptKind::P2wsh,
                    OffChainScope::default(),
                    &Fetch::Failed,
                )),
                (440, 1200),
                "narrow",
                theme,
                (440, 1200),
            );
            let label = shown
                .text
                .iter()
                .find(|(text, _)| text == "Script type")
                .unwrap()
                .1;
            let status = shown
                .text
                .iter()
                .find(|(text, _)| text == "Keys hidden until spent")
                .unwrap()
                .1;
            assert!(
                status.y > label.y + label.height,
                "the value must stack below its label"
            );
            assert!(status.x + status.width <= 440.0);
        }
    }
}
