use super::{NavContext, SubItem};
use crate::app::features;
use crate::app::menu::{MarketplaceSubMenu, Menu, P2PSubMenu};
use coincube_ui::icon::{bitcoin_icon, person_icon};

/// Secondary-rail items for the Marketplace section. Buy/Sell is only
/// shown when a vault is present (KYC flow requires on-chain send);
/// P2P is only shown when `has_p2p` is set. The P2P sub-leaves
/// (Overview / My Trades / Chat / Create Order / Settings) are NOT in
/// the rail — they render as a tab bar inside the P2P content panel
/// (plan §12, decision Q1-B).
///
/// On top of those structural gates, each item carries two more:
/// - A **server gate** (`/connect/features` via [`NavContext::marketplace_flags`]):
///   when the server switches a feature off, its item is *hidden* — a launch
///   kill-switch, not a "coming soon on this network" state. Fail-closed, so
///   the whole section is hidden until features load. See
///   [`crate::app::features::MarketplaceServerFlags`].
/// - A **network gate** (via [`crate::app::features`]): a server-enabled
///   feature with no backend on the current network stays in the rail but
///   renders greyed out with an explanatory popover.
pub fn items(ctx: &NavContext) -> Vec<SubItem> {
    let mut items = Vec::new();

    // Server gate first (`p2p_on`/`buy_sell_on` fold in the Marketplace master
    // switch), so a server-disabled feature is omitted rather than greyed.
    if ctx.has_p2p && ctx.marketplace_flags.p2p_on() {
        items.push(
            SubItem::new(
                "P2P",
                person_icon,
                Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Overview)),
                |m| matches!(m, Menu::Marketplace(MarketplaceSubMenu::P2P(_))),
            )
            .disabled(
                features::p2p(ctx.network, ctx.p2p_test_coordinator)
                    .reason()
                    .map(str::to_string),
            ),
        );
    }

    // Buy/Sell requires a constructed `BuySellPanel`, which in turn
    // requires a vault wallet. Until that panel can render a "needs
    // vault" placeholder without a wallet, keep it gated here so
    // users aren't sent to an orphan route.
    if ctx.has_vault && ctx.marketplace_flags.buy_sell_on() {
        items.push(
            SubItem::new(
                "Buy/Sell",
                bitcoin_icon,
                Menu::Marketplace(MarketplaceSubMenu::BuySell),
                |m| matches!(m, Menu::Marketplace(MarketplaceSubMenu::BuySell)),
            )
            .disabled(features::buy_sell(ctx.network).reason().map(str::to_string)),
        );
    }

    items
}

/// Landing route for a Marketplace navigation click.
///
/// Only reached when Marketplace is shown, i.e. at least one child is
/// structurally present *and* server-permitted. A child must clear the server
/// gate (`p2p_on`/`buy_sell_on`) to be a candidate at all; among those we
/// prefer one also available on the current network, so the click never drops
/// the user onto a disabled panel when an enabled sibling exists. If every
/// server-permitted child is network-disabled we still pick one — P2P routes
/// to Settings (where the user adds a coordinator to lift the network gate),
/// Buy/Sell to its own (greyed) panel.
pub(super) fn marketplace_landing_menu(ctx: &NavContext<'_>) -> Menu {
    let p2p = Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Overview));
    let p2p_settings = Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Settings));
    let buy_sell = Menu::Marketplace(MarketplaceSubMenu::BuySell);

    let p2p_server = ctx.has_p2p && ctx.marketplace_flags.p2p_on();
    let buy_sell_server = ctx.has_vault && ctx.marketplace_flags.buy_sell_on();
    let p2p_net_ok =
        p2p_server && features::p2p(ctx.network, ctx.p2p_test_coordinator).is_available();
    let buy_sell_net_ok = buy_sell_server && features::buy_sell(ctx.network).is_available();

    if p2p_net_ok {
        p2p
    } else if buy_sell_net_ok {
        buy_sell
    } else if p2p_server {
        p2p_settings
    } else if buy_sell_server {
        buy_sell
    } else {
        p2p_settings
    }
}
