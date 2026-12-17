//! Duress recovery flow (Phase 6) and enrollment wizard (Phases 2 & 8) views.
//!
//! Both render `Element<ConnectAccountMessage>` and emit
//! `ConnectAccountMessage::Duress(DuressMessage::…)`. The recovery view is shown
//! as a [`ConnectFlowStep`](crate::app::state::connect::ConnectFlowStep); the
//! wizard is shown in place of the duress dashboard panel while
//! `ConnectAccountPanel::duress_enroll` is `Some`.

use coincube_ui::locale::copy as localized_copy;
use coincube_ui::localized_format;
use coincube_ui::{
    color,
    component::{button, text},
    theme,
    widget::*,
};
use iced::Length;

use crate::app::state::connect::{
    DecoyCandidate, DuressDisableState, DuressEnrollState, DuressEnrollStep, DuressLocalArmState,
};
use crate::app::view::{ConnectAccountMessage, DuressMessage};
use crate::services::duress::enroll::{DuressDelay, MIN_ALL_CLEAR_LEN};

fn msg(m: DuressMessage) -> ConnectAccountMessage {
    ConnectAccountMessage::Duress(m)
}

fn card(content: Column<'_, ConnectAccountMessage>) -> Element<'_, ConnectAccountMessage> {
    Container::new(content.padding(20).spacing(8))
        // Drawn on the Connect page and inside the panel-filled Connect sheet: keeps its outline (R4).
        .style(theme::card::outlined)
        .width(Length::Fill)
        .into()
}

// =============================================================================
// Phase 6 — post-lockout recovery
// =============================================================================

/// The recovery screen shown first after sign-in when the account is in duress.
pub fn recovery_ux<'a>(
    unlock_at: Option<&chrono::DateTime<chrono::Utc>>,
    passphrase: &'a str,
    submitting: bool,
    cleared: bool,
) -> Element<'a, ConnectAccountMessage> {
    let mut col = Column::new()
        .spacing(16)
        .max_width(640)
        .push(text::h4_bold(localized_copy("Duress Mode")).style(theme::text::primary));

    if cleared {
        // Phase 6 Task 6.2 hand-off into the CRK download / restore flow.
        col = col
            .push(text::p1_regular(localized_copy(
                "Duress cleared. Download your Cube Recovery Kit to restore your Cubes.",
            )))
            .push(
                button::primary(None, localized_copy("Continue"))
                    .width(Length::Fixed(220.0))
                    .on_press(msg(DuressMessage::FinishRecovery)),
            );
        return col.width(Length::Fill).into();
    }

    let now = chrono::Utc::now();
    let locked = unlock_at.map(|u| now < *u).unwrap_or(false);

    if locked {
        let when = unlock_at
            .map(|u| {
                let local = u.with_timezone(&chrono::Local);
                local
                    .format(&coincube_ui::locale::date_pattern(
                        "%b %d, %Y %H:%M %Z",
                        &local,
                    ))
                    .to_string()
            })
            .unwrap_or_else(|| "later".to_string());
        col = col.push(
            Column::new()
                .push(text::p1_bold(localized_copy("Account locked")).style(theme::text::warning))
                .push(
                    text::p2_regular(localized_format!(
                        "Account is locked until {when}. Come back then.",
                        "La cuenta está bloqueada hasta {when}. Vuelve después de esa hora."
                    ))
                    .style(theme::text::secondary),
                ),
        );
        return col.width(Length::Fill).into();
    }

    // Window elapsed — collect the all-clear passphrase.
    let submit: Element<ConnectAccountMessage> = if submitting {
        button::primary(None, localized_copy("Clearing…"))
            .width(Length::Fixed(220.0))
            .into()
    } else {
        button::primary(None, localized_copy("Clear Duress"))
            .width(Length::Fixed(220.0))
            .on_press(msg(DuressMessage::SubmitClear))
            .into()
    };

    col = col.push(card(
        Column::new()
            .push(
                text::p1_bold(localized_copy("Enter your all-clear passphrase"))
                    .style(theme::text::primary),
            )
            .push(
                text::p2_regular(localized_copy("All-clear passphrase"))
                    .style(theme::text::secondary),
            )
            .push(
                TextInput::new(localized_copy("All-clear passphrase"), passphrase)
                    .on_input(|v| msg(DuressMessage::RecoveryPassphraseChanged(v)))
                    .on_submit(msg(DuressMessage::SubmitClear))
                    .secure(true)
                    .padding(15),
            )
            .push(iced::widget::Space::new().height(Length::Fixed(8.0)))
            .push(
                Row::new()
                    .spacing(12)
                    .align_y(iced::Alignment::Center)
                    .push(submit)
                    .push(
                        button::transparent(None, localized_copy("Forgot all-clear passphrase?"))
                            .on_press(msg(DuressMessage::ForgotAllClear)),
                    ),
            ),
    ));

    col.width(Length::Fill).into()
}

// =============================================================================
// Issue 2 — disable (step-up re-auth)
// =============================================================================

/// The "Disable Duress Mode" step-up dialog. Takes over the duress panel (like
/// the enrollment wizard) while `ConnectAccountPanel::duress_disable` is `Some`.
/// Which factor is asked for depends on the device — see
/// [`crate::app::DuressStepUpMethod`], probed once when the dialog opens:
///
/// * **PIN** — re-enter the regular unlock PIN of any PIN-protected Cube here,
///   never the duress PIN. Any such Cube anchors it because duress arms and
///   disarms across all of them at once, so there is no canonical one to name.
/// * **Passkey** — a device whose Cubes are all passkey Cubes has no PIN to
///   re-enter, so a fresh assertion stands in. Same class of proof: this
///   machine plus the user's biometric, neither of which a stolen Connect
///   session carries.
/// * **Unavailable** — neither, so the disable is refused here.
///
/// The dialog therefore has four shapes, including the one where the probe has
/// not landed yet. It opens neutral rather than defaulting to the PIN field,
/// which would flicker into a passkey button on the device that needs it most.
pub fn disable_ux(state: &DuressDisableState) -> Element<'_, ConnectAccountMessage> {
    use crate::app::DuressStepUpMethod;

    // (card body, confirm button) per factor. The confirm button is absent where
    // there is nothing to confirm with — a dead button on a device that cannot
    // proceed just invites repeated pressing.
    let (body, confirm): (
        Column<ConnectAccountMessage>,
        Option<Element<ConnectAccountMessage>>,
    ) = match &state.method {
        // The probe is still running. Say so plainly rather than showing a
        // PIN field that might be replaced by a passkey button a moment
        // later.
        None => (
            Column::new()
                .push(text::p1_bold(localized_copy("Checking this device…")).style(theme::text::primary))
                .push(
                    text::p2_regular(localized_copy("Looking for a Cube here that can confirm it's you."))
                        .style(theme::text::secondary),
                ),
            None,
        ),
        Some(DuressStepUpMethod::Pin) => (
            Column::new()
                .push(text::p1_bold(localized_copy("Confirm with a Cube unlock PIN")).style(theme::text::primary))
                .push(
                    text::p2_regular(
                        localized_copy("Turning off duress disarms it on all your devices. Enter the \
                             regular unlock PIN of any PIN-protected Cube on this device — \
                             not your duress PIN."),
                    )
                    .style(theme::text::secondary),
                )
                .push(iced::widget::Space::new().height(Length::Fixed(8.0)))
                .push(
                    TextInput::new(localized_copy("Unlock PIN for a PIN-protected Cube"), &state.pin)
                        .on_input(|v| msg(DuressMessage::DisablePinChanged(v)))
                        .on_submit(msg(DuressMessage::DisableSubmit))
                        .secure(true)
                        .padding(15),
                ),
            Some(if state.submitting {
                button::primary(None, localized_copy("Disabling…"))
                    .width(Length::Fixed(220.0))
                    .into()
            } else {
                button::primary(None, localized_copy("Disable Duress Mode"))
                    .width(Length::Fixed(220.0))
                    .on_press_maybe(
                        (!state.pin.is_empty()).then(|| msg(DuressMessage::DisableSubmit)),
                    )
                    .into()
            }),
        ),
        // Deliberately not named "Touch ID": this same ceremony runs on Macs
        // without it, where macOS confirms with the login password or a
        // nearby iPhone instead — the reasoning `passkey_unlock` records for
        // its own copy.
        Some(DuressStepUpMethod::Passkey(cube)) => (
            Column::new()
                .push(text::p1_bold(localized_copy("Confirm with your passkey")).style(theme::text::primary))
                .push(
                    text::p2_regular(localized_format!(
                        "Turning off duress disarms it on all your devices. No Cube here \
                             uses an unlock PIN, so confirm with the passkey for '{}' instead.", "Apagando la duresa lo desarma en todos tus dispositivos. No Cube usa aquí un PIN desbloqueado, así que confirma con el llave de acceso para '{}' en su lugar.",
                        cube.name
                    ))
                    .style(theme::text::secondary),
                ),
            Some(if state.submitting {
                button::primary(None, localized_copy("Waiting for passkey…"))
                    .width(Length::Fixed(220.0))
                    .into()
            } else {
                button::primary(None, localized_copy("Confirm with passkey"))
                    .width(Length::Fixed(220.0))
                    .on_press(msg(DuressMessage::DisablePasskeySubmit))
                    .into()
            }),
        ),
        Some(DuressStepUpMethod::Unavailable) => (
            Column::new()
                .push(text::p1_bold(localized_copy("Can't confirm on this device")).style(theme::text::primary))
                .push(
                    text::p2_regular(crate::app::DURESS_STEP_UP_NO_PIN_MSG)
                        .style(theme::text::secondary),
                ),
            None,
        ),
    };

    let mut col = Column::new()
        .spacing(16)
        .max_width(640)
        .push(text::h4_bold(localized_copy("Disable Duress Mode")).style(theme::text::primary))
        .push(
            text::p2_regular(localized_copy(
                "Turns off duress on all your devices. Setting it up again is on hold for now.",
            ))
            .style(theme::text::secondary),
        )
        .push(card(body));

    if let Some(err) = &state.error {
        col =
            col.push(text::p2_regular(coincube_ui::locale::notice(err.clone())).color(color::RED));
    }

    col = col.push(
        Row::new()
            .spacing(12)
            .push(
                // Disabled mid-flight: cancelling between the server disable and
                // the local disarm would orphan the in-flight result.
                button::secondary(None, localized_copy("Cancel"))
                    .width(Length::Fixed(120.0))
                    .on_press_maybe((!state.submitting).then(|| msg(DuressMessage::DisableCancel))),
            )
            .push(iced::widget::Space::new().width(Length::Fill))
            .push_maybe(confirm),
    );

    col.width(Length::Fill).into()
}

// =============================================================================
// Phases 2 & 8 — enrollment wizard
// =============================================================================

/// CDSK-4: replaces new enrollment and its plan upsell during the duress hold.
pub fn on_hold_ux<'a>() -> Element<'a, ConnectAccountMessage> {
    Column::new()
        .spacing(16)
        .max_width(640)
        .push(text::h4_bold(localized_copy("Duress Mode")).style(theme::text::primary))
        .push(text::p1_regular(localized_copy(
            "Duress Mode setup is on hold.",
        )))
        .push(
            text::p2_regular(localized_copy(
                "Your Recovery Kit password stays on this device.",
            ))
            .style(theme::text::secondary),
        )
        .width(Length::Fill)
        .into()
}

/// The multi-step Duress v2 enrollment wizard: pick Decoy Cube → duress PIN →
/// all-clear passphrase → unlock delay → confirm. Single path — duress is a
/// paid feature behind the hard, server-verified Recovery-Kit gate.
pub fn enroll_ux(state: &DuressEnrollState) -> Element<'_, ConnectAccountMessage> {
    // CDSK-4: keep setup steps unreachable while enrollment is on hold,
    // including from a stale wizard.
    if crate::services::duress::enroll::ENROLLMENT_ON_HOLD {
        return on_hold_ux();
    }
    enroll_ux_inner(state)
}

/// Inner renderer for the 5-step Duress v2 enrollment wizard (called by
/// [`enroll_ux`] after the `ENROLLMENT_ON_HOLD` gate, and directly testable in
/// unit presentation tests).
pub(crate) fn enroll_ux_inner(state: &DuressEnrollState) -> Element<'_, ConnectAccountMessage> {
    let body = match state.step {
        DuressEnrollStep::PickDecoy => pick_decoy_step(state),
        DuressEnrollStep::SetDuressPin => duress_pin_step(state),
        DuressEnrollStep::SetAllClear => all_clear_step(state),
        DuressEnrollStep::PickDelay => delay_step(state),
        DuressEnrollStep::Confirm => confirm_step(state),
    };

    let mut col = Column::new()
        .spacing(16)
        .max_width(640)
        .push(text::h4_bold(localized_copy("Set up Duress Mode")).style(theme::text::primary))
        .push(enrollment_progress(state.step))
        .push(body);

    if let Some(err) = &state.error {
        col =
            col.push(text::p2_regular(coincube_ui::locale::notice(err.clone())).color(color::RED));
    }

    // Navigation row: Back + (Next | Complete enrollment).
    let is_last = matches!(state.step, DuressEnrollStep::Confirm);
    let primary = if is_last {
        if state.submitting {
            button::primary(None, localized_copy("Enrolling…")).width(Length::Fixed(200.0))
        } else {
            button::primary(None, localized_copy("Complete enrollment"))
                .width(Length::Fixed(200.0))
                .on_press_maybe(
                    state
                        .memorized
                        .then(|| msg(DuressMessage::SubmitEnrollment)),
                )
        }
    } else {
        // Length and matching requirements are visible here; the state handler
        // still runs the full credential and collision validation on press.
        button::primary(None, localized_copy("Next"))
            .width(Length::Fixed(120.0))
            .on_press_maybe(enrollment_step_ready(state).then(|| msg(DuressMessage::EnrollNext)))
    };
    col = col.push(
        Row::new()
            .spacing(12)
            .push(
                // Inert on the first step: there is no previous step to return
                // to (matches the Cancel affordance's disabled pattern).
                button::secondary(None, localized_copy("Back"))
                    .width(Length::Fixed(120.0))
                    .on_press_maybe(
                        (!matches!(state.step, DuressEnrollStep::PickDecoy))
                            .then(|| msg(DuressMessage::EnrollBack)),
                    ),
            )
            .push(iced::widget::Space::new().width(Length::Fill))
            .push(
                // Disabled while submitting: cancelling mid-enroll would
                // zeroize the duress secrets before the server result lands.
                button::transparent(None, localized_copy("Cancel")).on_press_maybe(
                    (!state.submitting).then(|| msg(DuressMessage::CancelEnrollment)),
                ),
            )
            .push(primary),
    );

    col.width(Length::Fill).into()
}

/// Keep the five steps visible without exposing any entered credential. The
/// current step is named in text as well as color for keyboard and low-vision
/// users. A compact row fits within the Connect panel at its 1024px minimum.
fn enrollment_progress(step: DuressEnrollStep) -> Element<'static, ConnectAccountMessage> {
    let steps = [
        (DuressEnrollStep::PickDecoy, "Decoy"),
        (DuressEnrollStep::SetDuressPin, "PIN"),
        (DuressEnrollStep::SetAllClear, "All-clear"),
        (DuressEnrollStep::PickDelay, "Delay"),
        (DuressEnrollStep::Confirm, "Confirm"),
    ];
    let mut row = Row::new().spacing(8).width(Length::Fill);
    for (index, (item, label)) in steps.iter().enumerate() {
        let current = *item == step;
        let caption = if current {
            format!("{}. {} (current)", index + 1, label)
        } else {
            format!("{}. {}", index + 1, label)
        };
        let label = if current {
            text::caption(caption).style(theme::text::adaptive(color::ORANGE))
        } else {
            text::caption(caption).style(theme::text::secondary)
        };
        row = row.push(Container::new(label).width(Length::Fill));
    }
    row.into()
}

fn enrollment_step_ready(state: &DuressEnrollState) -> bool {
    match state.step {
        DuressEnrollStep::PickDecoy => {
            let selected_eligible = state.decoy_cube_id.as_deref().is_some_and(|id| {
                state
                    .decoy_candidates
                    .iter()
                    .any(|c| c.cube_id == id && c.is_eligible())
                    && state
                        .decoy_candidates
                        .iter()
                        .any(|c| c.cube_id != id && c.is_eligible())
            });
            selected_eligible
                && state.decoy_pin.len() == 4
                && state.decoy_pin.chars().all(|c| c.is_ascii_digit())
        }
        DuressEnrollStep::SetDuressPin => {
            state.duress_pin.len() == 4 && state.duress_pin == state.duress_pin_confirm
        }
        DuressEnrollStep::SetAllClear => state.all_clear.chars().count() >= MIN_ALL_CLEAR_LEN,
        DuressEnrollStep::PickDelay => true,
        DuressEnrollStep::Confirm => false,
    }
}

fn decoy_candidate_list<'a>(
    candidates: &'a [DecoyCandidate],
    selected_id: Option<&'a str>,
    on_select: impl Fn(String) -> DuressMessage + 'a,
) -> Column<'a, ConnectAccountMessage> {
    let mut list = Column::new().spacing(8);
    let eligible_count = candidates.iter().filter(|c| c.is_eligible()).count();
    if eligible_count < 2 {
        list = list.push(
            text::p2_regular(localized_copy(
                "Create at least two PIN-protected local Cubes on this device (one Decoy Cube and \
                 at least one Real Cube to protect) to use Decoy Mode.",
            ))
            .style(theme::text::warning),
        );
    }
    for candidate in candidates {
        let selected = selected_id == Some(candidate.cube_id.as_str());
        let label = if candidate.is_recommended() {
            format!("{} — Recommended", candidate.name)
        } else if candidate.is_passkey {
            format!("{} — Passkey (ineligible)", candidate.name)
        } else if !candidate.pin_protected {
            format!("{} — No local PIN seed", candidate.name)
        } else {
            candidate.name.clone()
        };
        let mut btn = Button::new(text::p2_regular(label))
            .padding([10, 14])
            .width(Length::Fill)
            .style(if selected {
                selected_delay_style
            } else {
                theme::button::secondary
            });
        if candidate.is_eligible() {
            let id = candidate.cube_id.clone();
            btn = btn.on_press(msg(on_select(id)));
        }
        list = list.push(btn);
    }
    list
}

fn pick_decoy_step(state: &DuressEnrollState) -> Element<'_, ConnectAccountMessage> {
    let pin_valid =
        state.decoy_pin.len() == 4 && state.decoy_pin.chars().all(|c| c.is_ascii_digit());
    let hint_color = if state.decoy_pin.is_empty() {
        color::GREY_3
    } else if pin_valid {
        color::GREEN
    } else {
        color::RED
    };

    let col = Column::new()
        .push(text::p1_bold(localized_copy("Pick your Decoy Cube")).style(theme::text::primary))
        .push(
            text::p2_regular(localized_copy(
                "When you enter your duress PIN on an armed PIN-protected Real Cube, COINCUBE silently opens this \
                 Decoy Cube instead while locking down your Connect account in the background. \
                 Fund this Cube with a small believable balance and use it occasionally so it \
                 looks active.",
            ))
            .style(theme::text::secondary),
        )
        .push(decoy_candidate_list(
            &state.decoy_candidates,
            state.decoy_cube_id.as_deref(),
            DuressMessage::DecoyCubeSelected,
        ))
        .push(iced::widget::Space::new().height(Length::Fixed(4.0)))
        .push(
            text::p2_regular(localized_copy("Decoy Cube unlock PIN (4 digits)"))
                .style(theme::text::secondary),
        )
        .push(
            text::caption(localized_copy(
                "Used once locally to seal your Decoy Cube into your Real Cubes' decoy slots. \
                 Never stored on disk.",
            ))
            .style(theme::text::secondary),
        )
        .push(
            TextInput::new(localized_copy("Decoy Cube unlock PIN"), &state.decoy_pin)
                .on_input(|v| msg(DuressMessage::DecoyPinChanged(zeroize::Zeroizing::new(v))))
                .secure(true)
                .padding(15),
        )
        .push(
            text::caption(localized_copy("Must be exactly 4 digits."))
                .style(theme::text::adaptive(hint_color)),
        )
        .push(iced::widget::Space::new().height(Length::Fixed(4.0)))
        .push(
            CheckBox::new(state.scrub_real_vaults_on_decoy)
                .label(localized_copy("Scrub real Vaults on decoy unlock"))
                .on_toggle(|v| msg(DuressMessage::ScrubRealVaultsToggled(v)))
                .style(theme::checkbox::primary),
        )
        .push(
            text::caption(scrub_explanation(state.scrub_real_vaults_on_decoy))
                .style(theme::text::secondary),
        )
        .push(iced::widget::Space::new().height(Length::Fixed(8.0)))
        .push(text::p2_regular(localized_copy(
            "Wipe-only mode erases every Cube on this device when you enter the duress PIN. No Decoy Cube is needed.",
        )))
        .push(
            button::secondary(None, localized_copy("Continue with wipe-only mode"))
                .on_press(msg(DuressMessage::UseWipeOnly)),
        );

    card(col)
}

fn scrub_explanation(enabled: bool) -> &'static str {
    if enabled {
        localized_copy(
            "On: decoy unlock erases all other local Cubes, including their keychain secrets, Vaults and Spark data. Your Decoy Cube is preserved.",
        )
    } else {
        localized_copy(
            "Off: decoy unlock hides your other Cubes. Turning this on erases all other local Cubes, including their keychain secrets, Vaults and Spark data. Your Decoy Cube is preserved.",
        )
    }
}

fn duress_pin_step(state: &DuressEnrollState) -> Element<'_, ConnectAccountMessage> {
    let pin_valid =
        state.duress_pin.len() == 4 && state.duress_pin.chars().all(|c| c.is_ascii_digit());
    let confirm_valid = state.duress_pin == state.duress_pin_confirm;

    let hint_color = if state.duress_pin.is_empty() {
        color::GREY_3
    } else if pin_valid {
        color::GREEN
    } else {
        color::RED
    };

    let decoy_label = state.selected_decoy_name().unwrap_or("your Decoy Cube");
    let description = if state.decoy_cube_id.is_none() {
        localized_copy("Choose a PIN you don't use to unlock any Cube. Entering this PIN on an armed Cube wipes all Cubes on this device and signals Connect to lock your account.").to_owned()
    } else if state.scrub_real_vaults_on_decoy {
        format!(
            "Choose a PIN you don't use to unlock any Cube (including {decoy_label}). Entering \
             this PIN on an armed PIN-protected Real Cube opens {decoy_label}, silently locks down your Connect \
             account, and crypto-shreds your Real Cubes on this device."
        )
    } else {
        format!(
            "Choose a PIN you don't use to unlock any Cube (including {decoy_label}). Entering \
             this PIN on an armed PIN-protected Real Cube opens {decoy_label} and hides your Real Cubes while \
             silently locking down your Connect account."
        )
    };

    let mut col = Column::new()
        .push(text::p1_bold(localized_copy("Set your duress PIN")).style(theme::text::primary))
        .push(text::p2_regular(description).style(theme::text::secondary))
        .push(
            text::p2_regular(localized_copy("Duress PIN (4 digits)")).style(theme::text::secondary),
        )
        .push(
            TextInput::new("Duress PIN", &state.duress_pin)
                .on_input(|v| msg(DuressMessage::DuressPinChanged(v)))
                .secure(true)
                .padding(15),
        )
        .push(
            text::caption(localized_copy("Must be exactly 4 digits."))
                .style(theme::text::adaptive(hint_color)),
        )
        .push(text::p2_regular(localized_copy("Confirm duress PIN")).style(theme::text::secondary))
        .push(
            TextInput::new(
                localized_copy("Confirm duress PIN"),
                &state.duress_pin_confirm,
            )
            .on_input(|v| msg(DuressMessage::DuressPinConfirmChanged(v)))
            .secure(true)
            .padding(15),
        );

    if !state.duress_pin_confirm.is_empty() && !confirm_valid {
        col = col.push(
            text::caption(localized_copy("PINs do not match."))
                .style(theme::text::adaptive(color::RED)),
        );
    }

    card(col)
}

fn all_clear_step(state: &DuressEnrollState) -> Element<'_, ConnectAccountMessage> {
    card(
        Column::new()
            .push(
                text::p1_bold(localized_copy("Set your all-clear passphrase"))
                    .style(theme::text::primary),
            )
            .push(
                text::p2_regular(format!(
                "A memorable phrase, at least {MIN_ALL_CLEAR_LEN} characters. You'll need this \
                 to recover your account from a trusted device — choose something you can \
                 remember even after months of disuse.",
            ))
                .style(theme::text::secondary),
            )
            .push(
                text::p2_regular(localized_copy("All-clear passphrase"))
                    .style(theme::text::secondary),
            )
            .push(
                TextInput::new(localized_copy("All-clear passphrase"), &state.all_clear)
                    .on_input(|v| msg(DuressMessage::AllClearChanged(v)))
                    .secure(true)
                    .padding(15),
            )
            .push(
                text::caption(format!("At least {MIN_ALL_CLEAR_LEN} characters."))
                    .style(theme::text::secondary),
            ),
    )
}

fn delay_step(state: &DuressEnrollState) -> Element<'_, ConnectAccountMessage> {
    let mut chips = Row::new().spacing(8);
    for d in DuressDelay::ALL {
        let selected = d == state.delay;
        let chip = if selected {
            button::secondary(None, d.label())
                .style(selected_delay_style)
                .width(Length::Fixed(90.0))
                .on_press(msg(DuressMessage::DelaySelected(d)))
        } else {
            button::secondary(None, d.label())
                .width(Length::Fixed(90.0))
                .on_press(msg(DuressMessage::DelaySelected(d)))
        };
        chips = chips.push(chip);
    }
    card(
        Column::new()
            .push(text::p1_bold(localized_copy("Pick an unlock delay")).style(theme::text::primary))
            .push(
                text::p2_regular(localized_copy(
                    "Connect refuses recovery-kit downloads during this window, giving you time \
                 to reach a trusted device.",
                ))
                .style(theme::text::secondary),
            )
            .push(iced::widget::Space::new().height(Length::Fixed(8.0)))
            .push(chips)
            .push(
                text::caption(localized_format!(
                    "Selected unlock delay: {}",
                    "Retraso de desbloqueo seleccionado: {}",
                    state.delay.label()
                ))
                .style(theme::text::secondary),
            ),
    )
}

fn selected_delay_style(
    theme: &theme::Theme,
    status: iced::widget::button::Status,
) -> iced::widget::button::Style {
    let mut style = theme::button::secondary(theme, status);
    style.background = Some(iced::Background::Color(theme.colors.shell.selected));
    style.text_color = theme.colors.shell.ink;
    style.border.color = theme.colors.shell.accent;
    style.border.width = 1.0;
    style
}

fn confirm_step(state: &DuressEnrollState) -> Element<'_, ConnectAccountMessage> {
    let decoy_name = state.selected_decoy_name().unwrap_or("Not selected");
    let decoy_behavior = if state.scrub_real_vaults_on_decoy {
        "Crypto-shred & unlink Real Cubes on decoy unlock"
    } else {
        "Hide Real Cubes silently in Stealth Decoy Session"
    };

    let summary = Column::new().spacing(4);
    let summary = if state.decoy_cube_id.is_some() {
        summary
            .push(
                text::p2_regular(format!("• Decoy Cube: {decoy_name}"))
                    .style(theme::text::secondary),
            )
            .push(
                text::p2_regular(format!("• Real Cubes behavior: {decoy_behavior}"))
                    .style(theme::text::secondary),
            )
    } else {
        summary.push(
            text::p2_regular(localized_copy(
                "• Wipe-only mode: erase every Cube on this device",
            ))
            .style(theme::text::secondary),
        )
    }
    .push(
        text::p2_regular(format!("• Unlock delay: {}", state.delay.label()))
            .style(theme::text::secondary),
    );

    let creds = Column::new()
        .spacing(4)
        .push(text::p2_regular(localized_copy("• Duress PIN")).style(theme::text::secondary))
        .push(
            text::p2_regular(localized_copy("• All-clear passphrase"))
                .style(theme::text::secondary),
        );

    card(
        Column::new()
            .push(
                text::p1_bold(localized_copy("Memorize your credentials"))
                    .style(theme::text::primary),
            )
            .push(summary)
            .push(iced::widget::Space::new().height(Length::Fixed(6.0)))
            .push(
                text::p2_regular(localized_copy(
                    "Make sure you have memorized the following. They are never shown again.",
                ))
                .style(theme::text::secondary),
            )
            .push(creds)
            .push(iced::widget::Space::new().height(Length::Fixed(8.0)))
            .push(
                CheckBox::new(state.memorized)
                    .label(localized_copy("I have memorized all credentials"))
                    .on_toggle(|v| msg(DuressMessage::MemorizedToggled(v)))
                    .style(theme::checkbox::primary),
            ),
    )
}

/// Honest local-arming form for an already-enrolled Connect account: re-arms
/// newly created Real Cubes on an armed desktop OR arms a second desktop
/// without re-enrolling on the server.
pub fn local_arm_ux(state: &DuressLocalArmState) -> Element<'_, ConnectAccountMessage> {
    if crate::services::duress::enroll::ENROLLMENT_ON_HOLD {
        return on_hold_ux();
    }
    local_arm_ux_inner(state)
}

/// Inner renderer for [`local_arm_ux`], directly testable in unit presentation
/// tests.
pub(crate) fn local_arm_ux_inner(
    state: &DuressLocalArmState,
) -> Element<'_, ConnectAccountMessage> {
    let title = if state.is_second_desktop {
        localized_copy("Arm this device")
    } else {
        localized_copy("Arm new Cubes on this device")
    };
    let subtitle = if state.is_second_desktop {
        localized_copy(
            "Duress Mode is already enabled on your Connect account, but this computer isn't \
             armed yet. Pick a local Decoy Cube (fund it with a small believable balance and use \
             it occasionally so it looks active) and enter your duress PIN to arm each eligible PIN-protected Real Cube \
             here without changing your Connect enrollment.",
        )
    } else {
        localized_copy(
            "One or more Real Cubes created after enrollment aren't armed yet. Confirm your \
             Decoy Cube and existing duress PIN to seal decoy slots onto each eligible PIN-protected Real Cube on this \
             device.",
        )
    };

    let form_ready = local_arm_form_ready(state);

    let mut form = Column::new()
        .push(text::p2_regular(subtitle).style(theme::text::secondary))
        .push(decoy_candidate_list(
            &state.decoy_candidates,
            state.decoy_cube_id.as_deref(),
            DuressMessage::LocalArmDecoyCubeSelected,
        ))
        .push(
            text::p2_regular(localized_copy("Decoy Cube unlock PIN (4 digits)"))
                .style(theme::text::secondary),
        )
        .push(
            TextInput::new(localized_copy("Decoy Cube unlock PIN"), &state.decoy_pin)
                .on_input(|v| {
                    msg(DuressMessage::LocalArmDecoyPinChanged(
                        zeroize::Zeroizing::new(v),
                    ))
                })
                .secure(true)
                .padding(15),
        )
        .push(
            text::p2_regular(localized_copy("Duress PIN (4 digits)")).style(theme::text::secondary),
        )
        .push(
            TextInput::new(localized_copy("Duress PIN"), &state.duress_pin)
                .on_input(|v| {
                    msg(DuressMessage::LocalArmPinChanged(zeroize::Zeroizing::new(
                        v,
                    )))
                })
                .secure(true)
                .padding(15),
        )
        .push(text::p2_regular(localized_copy("Confirm duress PIN")).style(theme::text::secondary))
        .push(
            TextInput::new(
                localized_copy("Confirm duress PIN"),
                &state.duress_pin_confirm,
            )
            .on_input(|v| {
                msg(DuressMessage::LocalArmPinConfirmChanged(
                    zeroize::Zeroizing::new(v),
                ))
            })
            .secure(true)
            .padding(15),
        );

    if !state.duress_pin_confirm.is_empty() && state.duress_pin != state.duress_pin_confirm {
        form = form.push(
            text::caption(localized_copy("PINs do not match."))
                .style(theme::text::adaptive(color::RED)),
        );
    }

    form = form.push(
        CheckBox::new(state.scrub_real_vaults_on_decoy)
            .label(localized_copy("Scrub real Vaults on decoy unlock"))
            .on_toggle(|v| msg(DuressMessage::LocalArmScrubToggled(v)))
            .style(theme::checkbox::primary),
    );

    form = form.push(
        text::caption(scrub_explanation(state.scrub_real_vaults_on_decoy))
            .style(theme::text::secondary),
    );
    let mut col = Column::new()
        .spacing(16)
        .max_width(640)
        .push(text::h4_bold(title).style(theme::text::primary))
        .push(card(form));

    if let Some(err) = &state.error {
        col =
            col.push(text::p2_regular(coincube_ui::locale::notice(err.clone())).color(color::RED));
    }

    let submit_label = if state.submitting {
        localized_copy("Arming…")
    } else if state.is_second_desktop {
        localized_copy("Arm this device")
    } else {
        localized_copy("Arm new Cubes")
    };
    let submit_btn = if state.submitting {
        button::primary(None, submit_label).width(Length::Fixed(180.0))
    } else {
        button::primary(None, submit_label)
            .width(Length::Fixed(180.0))
            .on_press_maybe(form_ready.then(|| msg(DuressMessage::SubmitLocalArm)))
    };

    col = col.push(
        Row::new()
            .spacing(12)
            .push(iced::widget::Space::new().width(Length::Fill))
            .push(
                button::transparent(None, localized_copy("Cancel")).on_press_maybe(
                    (!state.submitting).then(|| msg(DuressMessage::CancelLocalArm)),
                ),
            )
            .push(submit_btn),
    );

    col.width(Length::Fill).into()
}

fn local_arm_form_ready(state: &DuressLocalArmState) -> bool {
    let selected_eligible = state.decoy_cube_id.as_deref().is_some_and(|id| {
        state
            .decoy_candidates
            .iter()
            .any(|c| c.cube_id == id && c.is_eligible())
            && state
                .decoy_candidates
                .iter()
                .any(|c| c.cube_id != id && c.is_eligible())
    });
    selected_eligible
        && state.decoy_pin.len() == 4
        && state.decoy_pin.chars().all(|c| c.is_ascii_digit())
        && state.duress_pin.len() == 4
        && state.duress_pin.chars().all(|c| c.is_ascii_digit())
        && state.duress_pin == state.duress_pin_confirm
}

#[cfg(test)]
mod presentation_tests {
    use super::*;
    use crate::app::view::shared::landing::capture;

    fn sample_candidates() -> Vec<DecoyCandidate> {
        vec![
            DecoyCandidate {
                cube_id: "decoy-spark".to_string(),
                name: "Everyday Spark".to_string(),
                has_vault: false,
                is_passkey: false,
                pin_protected: true,
            },
            DecoyCandidate {
                cube_id: "real-vault".to_string(),
                name: "Savings Vault".to_string(),
                has_vault: true,
                is_passkey: false,
                pin_protected: true,
            },
            DecoyCandidate {
                cube_id: "passkey-cube".to_string(),
                name: "Passkey Cube".to_string(),
                has_vault: false,
                is_passkey: true,
                pin_protected: false,
            },
        ]
    }

    fn sample_enroll_state(step: DuressEnrollStep) -> DuressEnrollState {
        DuressEnrollState {
            step,
            decoy_candidates: sample_candidates(),
            decoy_cube_id: Some("decoy-spark".to_string()),
            decoy_pin: String::new(),
            scrub_real_vaults_on_decoy: false,
            duress_pin: String::new(),
            duress_pin_confirm: String::new(),
            all_clear: String::new(),
            delay: DuressDelay::default(),
            memorized: true,
            submitting: false,
            error: None,
            pending_code: None,
        }
    }

    #[test]
    fn enrollment_hold_hides_every_wizard_step_in_both_themes() {
        let mut state = sample_enroll_state(DuressEnrollStep::PickDecoy);
        for (appearance, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            for (step, label, scenario) in [
                (DuressEnrollStep::PickDecoy, "Pick your Decoy Cube", "decoy"),
                (DuressEnrollStep::SetDuressPin, "Set your duress PIN", "pin"),
                (
                    DuressEnrollStep::SetAllClear,
                    "Set your all-clear passphrase",
                    "all-clear",
                ),
                (DuressEnrollStep::PickDelay, "Pick an unlock delay", "delay"),
                (
                    DuressEnrollStep::Confirm,
                    "Memorize your credentials",
                    "confirm",
                ),
            ] {
                state.step = step;
                let inspection = capture::inspect_wide_content(
                    &format!("duress-enroll-{scenario}"),
                    enroll_ux(&state),
                    (1024, 768),
                    appearance,
                    theme,
                    640,
                );
                assert!(inspection.contains("on hold"));
                assert!(!inspection.contains(label), "{} must be hidden", scenario);
                assert!(!inspection.contains("Next"));
                assert!(!inspection.contains("Complete enrollment"));
            }
        }
    }

    #[test]
    fn v2_wizard_inner_renders_all_five_steps_in_both_themes() {
        let mut state = sample_enroll_state(DuressEnrollStep::PickDecoy);
        for (appearance, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            for (step, expected_phrase, scenario) in [
                (
                    DuressEnrollStep::PickDecoy,
                    "Fund this Cube with a small believable balance",
                    "v2-decoy",
                ),
                (
                    DuressEnrollStep::SetDuressPin,
                    "Set your duress PIN",
                    "v2-pin",
                ),
                (
                    DuressEnrollStep::SetAllClear,
                    "Set your all-clear passphrase",
                    "v2-all-clear",
                ),
                (
                    DuressEnrollStep::PickDelay,
                    "Pick an unlock delay",
                    "v2-delay",
                ),
                (
                    DuressEnrollStep::Confirm,
                    "Decoy Cube: Everyday Spark",
                    "v2-confirm",
                ),
            ] {
                state.step = step;
                let inspection = capture::inspect_wide_content(
                    &format!("duress-enroll-{scenario}"),
                    enroll_ux_inner(&state),
                    (1024, 768),
                    appearance,
                    theme,
                    640,
                );
                assert!(
                    inspection.contains(expected_phrase),
                    "{} ({}) missing expected copy: {}",
                    scenario,
                    appearance,
                    expected_phrase
                );
            }
        }
    }

    #[test]
    fn local_arm_ux_renders_for_new_cubes_and_second_desktop_in_both_themes() {
        for is_second_desktop in [false, true] {
            let state = DuressLocalArmState {
                is_second_desktop,
                decoy_candidates: sample_candidates(),
                decoy_cube_id: Some("decoy-spark".to_string()),
                decoy_pin: String::new(),
                duress_pin: String::new(),
                duress_pin_confirm: String::new(),
                scrub_real_vaults_on_decoy: false,
                submitting: false,
                error: None,
                attempt: 0,
            };
            let expected_heading = if is_second_desktop {
                "Arm this device"
            } else {
                "Arm new Cubes on this device"
            };
            for (appearance, theme) in [
                ("dark", theme::Theme::dark()),
                ("light", theme::Theme::light()),
            ] {
                let held = capture::inspect_wide_content(
                    "duress-local-arm-held",
                    local_arm_ux(&state),
                    (1024, 768),
                    appearance,
                    theme,
                    640,
                );
                assert!(held.contains("on hold"));

                let inner = capture::inspect_wide_content(
                    "duress-local-arm-inner",
                    local_arm_ux_inner(&state),
                    (1024, 768),
                    appearance,
                    theme,
                    640,
                );
                assert!(
                    inner.contains(expected_heading),
                    "missing heading {} in {}",
                    expected_heading,
                    appearance
                );
                assert!(inner.contains("Everyday Spark — Recommended"));
                assert!(inner.contains("Scrub real Vaults on decoy unlock"));
                assert!(inner.contains("Vaults and Spark data"));
            }
        }
    }
}
