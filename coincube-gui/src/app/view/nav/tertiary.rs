//! Sub-page items for routes that have a nested section level (e.g. Cube →
//! Settings → {General/About/Stats}, Marketplace → P2P → {Order Book / My
//! Trades / ...}, Vault → Settings → {Node / Wallet / Import-Export}).

use super::{NavContext, SubItem};
use crate::app::menu::{
    CubeSettingsOption, CubeSubMenu, MarketplaceSubMenu, Menu, P2PSubMenu, SettingsOption,
    SparkSettingsOption, SparkSubMenu, VaultSubMenu,
};
use coincube_ui::icon::{
    bitcoin_icon, chat_icon, graph_icon, home_icon, lightning_outline_icon, person_icon,
    phone_icon, plus_icon, receipt_icon, recovery_icon, settings_icon, tooltip_icon, wallet_icon,
    wrench_icon,
};

/// Returns the sub-page items for `menu`, or `None` when the route has none.
pub fn items_for(menu: &Menu, ctx: &NavContext) -> Option<Vec<SubItem>> {
    match menu {
        Menu::Cube(CubeSubMenu::Settings(_)) => Some(cube_settings_items(ctx.ai_access)),
        Menu::Spark(SparkSubMenu::Settings(_)) => Some(spark_settings_items()),
        Menu::Marketplace(MarketplaceSubMenu::P2P(_)) => Some(p2p_items()),
        Menu::Vault(VaultSubMenu::Settings(_)) => {
            Some(vault_settings_items(ctx.has_imported_bitcoin))
        }
        _ => None,
    }
}

fn cube_settings_items(ai_access: bool) -> Vec<SubItem> {
    let mut items = vec![
        SubItem::new(
            "General",
            wrench_icon,
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::General)),
            |m| {
                matches!(
                    m,
                    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::General))
                )
            },
        ),
        SubItem::new(
            "Recovery",
            recovery_icon,
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Recovery)),
            |m| {
                matches!(
                    m,
                    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Recovery))
                )
            },
        ),
        SubItem::new(
            "Payment checks",
            wallet_icon,
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::PaymentChecks)),
            |m| {
                matches!(
                    m,
                    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::PaymentChecks))
                )
            },
        ),
        SubItem::new(
            "Connections",
            settings_icon,
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Connections)),
            |m| {
                matches!(
                    m,
                    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Connections))
                )
            },
        ),
        SubItem::new(
            "Stats",
            graph_icon,
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Stats)),
            |m| {
                matches!(
                    m,
                    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Stats))
                )
            },
        ),
        // About sits at the bottom — reference info below the actionable tabs.
        SubItem::new(
            "About",
            tooltip_icon,
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::About)),
            |m| {
                matches!(
                    m,
                    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::About))
                )
            },
        ),
    ];

    if ai_access {
        items.insert(
            0,
            SubItem::new(
                "AI access",
                settings_icon,
                Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::AiAccess)),
                |m| {
                    matches!(
                        m,
                        Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::AiAccess))
                    )
                },
            ),
        );
    }

    if crate::feature_flags::CUBE_MEMBERS_UI_ENABLED {
        items.push(SubItem::new(
            "Members",
            person_icon,
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Members)),
            |m| {
                matches!(
                    m,
                    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Members))
                )
            },
        ));
    }

    items
}

fn spark_settings_items() -> Vec<SubItem> {
    vec![
        // `None` is treated as General by `set_current_panel`, so the
        // landing route (Settings(None) from a deep link) highlights here.
        SubItem::new(
            "General",
            wrench_icon,
            Menu::Spark(SparkSubMenu::Settings(Some(SparkSettingsOption::General))),
            |m| {
                matches!(
                    m,
                    Menu::Spark(SparkSubMenu::Settings(
                        Some(SparkSettingsOption::General) | None
                    ))
                )
            },
        ),
        SubItem::new(
            "Lightning Address",
            lightning_outline_icon,
            Menu::Spark(SparkSubMenu::Settings(Some(
                SparkSettingsOption::LightningAddress,
            ))),
            |m| {
                matches!(
                    m,
                    Menu::Spark(SparkSubMenu::Settings(Some(
                        SparkSettingsOption::LightningAddress
                    )))
                )
            },
        ),
    ]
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

fn vault_settings_items(imported: bool) -> Vec<SubItem> {
    vec![
        SubItem::new(
            "Wallet & signers",
            wallet_icon,
            Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::Wallet))),
            |m| {
                matches!(
                    m,
                    Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::Wallet)))
                        | Menu::Vault(VaultSubMenu::Settings(None))
                )
            },
        ),
        SubItem::new(
            "Node",
            bitcoin_icon,
            Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::Node))),
            |m| {
                matches!(
                    m,
                    Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::Node)))
                )
            },
        ),
        SubItem::new(
            "Mobile",
            phone_icon,
            Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::LocalSigning))),
            |m| {
                matches!(
                    m,
                    Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::LocalSigning)))
                )
            },
        )
        .disabled(imported.then(|| {
            "Pairing is unavailable for imported wallets: this wallet has no Mobile-eligible key in COINCUBE Desktop."
                .to_string()
        })),
        SubItem::new(
            "Data & exports",
            wallet_icon,
            Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::ImportExport))),
            |m| {
                matches!(
                    m,
                    Menu::Vault(VaultSubMenu::Settings(Some(SettingsOption::ImportExport)))
                )
            },
        ),
    ]
}
