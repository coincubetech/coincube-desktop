//! The Recovery Kit badge as drawn: one status word with its glyph, the same
//! in the Launcher and in Settings › Backup.

use coincube_ui::component::design::{self, Tone};
use coincube_ui::component::tooltip::tooltip_custom;
use coincube_ui::icon;
use coincube_ui::theme;
use coincube_ui::widget::Element;
use iced::widget::tooltip::Position;

use crate::app::settings::{KitBadge, KitTone};

/// The palette tone for a badge tone. Amber is the warning Partial alone.
pub fn tone(tone: KitTone) -> Tone {
    match tone {
        KitTone::Good => Tone::Good,
        KitTone::Neutral => Tone::Neutral,
        KitTone::Warn => Tone::Warn,
        KitTone::Bad => Tone::Bad,
        KitTone::Muted => Tone::Muted,
    }
}

/// The badge: its glyph and word in the badge's tone. No fill and no outline.
pub fn badge<'a, M: 'a>(badge: KitBadge) -> Element<'a, M> {
    let glyph = match badge {
        KitBadge::Full => icon::check_circle_icon(),
        KitBadge::PartialNoVault => icon::circle_half_icon(),
        KitBadge::PartialVaultNotCovered => icon::exclamation_circle_icon(),
        KitBadge::NoKit => icon::x_circle_icon(),
        KitBadge::NotChecked => icon::dash_circle_icon(),
    };
    design::status_badge(badge.label(), tone(badge.tone()))
        .icon(glyph)
        .into()
}

/// The (i) beside a Recovery Kit label. Hovering it shows `help`.
pub fn tip<'a, M: 'a>(help: &'a str) -> Element<'a, M> {
    tooltip_custom(
        help,
        icon::tooltip_icon()
            .size(14)
            .style(theme::design::text::muted),
        Position::Bottom,
    )
    .into()
}
