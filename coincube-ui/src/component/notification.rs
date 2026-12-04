use crate::widget::Container;

/// A warning notice: `message` as the title and `error` as its line (left
/// out when it only repeats the title). Draws the one notice anatomy
/// ([`super::notice`]).
pub fn warning<'a, T: 'a + Clone>(message: String, error: String) -> Container<'a, T> {
    let title = crate::locale::notice(message.clone());
    let mut notice = super::notice::notice(super::notice::NoticeTone::Warning, title);
    if error != message {
        notice = notice.detail(crate::locale::notice(error));
    }
    notice.into_container()
}

/// A blocking error card: a plain-language headline, a line saying what to do
/// next, an optional action button, and a short support reference.
///
/// This is the component every user-visible failure should route through. The
/// raw technical detail (a `reqwest::Error`, an SDK string, an HTTP body)
/// deliberately has no parameter here — it belongs in the log file, not on
/// screen. `reference` is the opaque code that ties what the user sees to the
/// logged detail, so support can triage without asking for a log dump (S7).
///
/// Draws the one notice anatomy ([`super::notice`]) in the error tone: the
/// panel washed in the tone, the action an outlined content button.
pub fn error_card<'a, T: 'a + Clone>(
    title: impl Into<String>,
    guidance: impl Into<String>,
    reference: impl Into<String>,
    action: Option<(&'static str, T)>,
) -> Container<'a, T> {
    let mut notice = super::notice::notice(
        super::notice::NoticeTone::Error,
        crate::locale::notice(title.into()),
    )
    .detail(crate::locale::notice(guidance.into()))
    .reference(reference);
    if let Some((label, message)) = action {
        notice = notice.action(crate::locale::copy(label), message);
    }
    notice.into_container()
}
