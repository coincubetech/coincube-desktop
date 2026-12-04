use crate::app::menu::Menu;
use coincube_ui::widget::Text;

/// One navigation sub-item.
///
/// `matches` exists because some submenu variants carry payload
/// (`Transactions(Option<Txid>)`, `Settings(Option<SettingsOption>)`, etc.)
/// so a plain `menu == &item.route` check won't highlight both the empty
/// and payload-carrying instances of the same logical item.
pub struct SubItem {
    pub label: &'static str,
    pub icon: fn() -> Text<'static>,
    pub route: Menu,
    pub matches: fn(&Menu) -> bool,
    /// `Some(reason)` => the item is greyed out and inert, with `reason`
    /// shown in a hover popover. Used for network-gated features (e.g.
    /// Buy/Sell off mainnet). `None` => a normal, clickable item.
    pub disabled_reason: Option<String>,
}

impl SubItem {
    /// A normal, enabled item.
    pub fn new(
        label: &'static str,
        icon: fn() -> Text<'static>,
        route: Menu,
        matches: fn(&Menu) -> bool,
    ) -> Self {
        Self {
            label,
            icon,
            route,
            matches,
            disabled_reason: None,
        }
    }

    /// Mark the item disabled with the given popover reason when `reason`
    /// is `Some`. `None` leaves it enabled — convenient for piping an
    /// [`crate::app::features::Availability`] reason straight through.
    pub fn disabled(mut self, reason: Option<String>) -> Self {
        self.disabled_reason = reason;
        self
    }
}
