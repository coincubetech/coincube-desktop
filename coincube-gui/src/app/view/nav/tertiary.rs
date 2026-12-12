//! Sub-page items for routes that have a nested section level (Marketplace →
//! P2P → {Book / My Trades / Chat / Create / Settings}).

use super::{NavContext, SubItem};
use crate::app::menu::{MarketplaceSubMenu, Menu, P2PSubMenu};
use coincube_ui::icon::{chat_icon, home_icon, plus_icon, receipt_icon, settings_icon};

/// Returns the sub-page items for `menu`, or `None` when the route has none.
pub fn items_for(menu: &Menu, _ctx: &NavContext) -> Option<Vec<SubItem>> {
    match menu {
        Menu::Marketplace(MarketplaceSubMenu::P2P(_)) => Some(p2p_items()),
        _ => None,
    }
}

fn p2p_items() -> Vec<SubItem> {
    vec![
        SubItem::new(
            "Book",
            home_icon,
            Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Overview)),
            |m| {
                matches!(
                    m,
                    Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Overview))
                )
            },
        ),
        SubItem::new(
            "My Trades",
            receipt_icon,
            Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::MyTrades)),
            |m| {
                matches!(
                    m,
                    Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::MyTrades))
                )
            },
        ),
        SubItem::new(
            "Chat",
            chat_icon,
            Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Chat)),
            |m| {
                matches!(
                    m,
                    Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Chat))
                )
            },
        ),
        SubItem::new(
            "Create",
            plus_icon,
            Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::CreateOrder)),
            |m| {
                matches!(
                    m,
                    Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::CreateOrder))
                )
            },
        ),
        SubItem::new(
            "Settings",
            settings_icon,
            Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Settings)),
            |m| {
                matches!(
                    m,
                    Menu::Marketplace(MarketplaceSubMenu::P2P(P2PSubMenu::Settings))
                )
            },
        ),
    ]
}
