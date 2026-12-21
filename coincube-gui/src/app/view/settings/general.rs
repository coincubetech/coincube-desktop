use coincube_ui::locale::copy as localized_copy;
use coincube_ui::locale::Text as CopyText;
use coincube_ui::localized_format;
use iced::widget::{mouse_area, Column, Container, Row, Space};
use iced::{Alignment, Length};

use coincube_ui::component::cube_mark::{self, CubeMarkStyle};
use coincube_ui::component::design::{
    segment, segmented, select, setting_row, toggle, ActionButton, ActionKind, SegmentSize, Tone,
};
use coincube_ui::component::text::*;
use coincube_ui::theme;
use coincube_ui::widget::Element;

use crate::app::cache;
use crate::app::menu::{CubeSettingsOption, CubeSubMenu, Menu, SettingsOption, VaultSubMenu};
use crate::app::settings::display::DisplayMode;
use crate::app::settings::fiat::PriceSetting;
use crate::app::settings::unit::{BitcoinDisplayUnit, UnitSetting};
use crate::app::settings::{
    kit_badge, ConnectKitHolds, DeviceKitRecord, KitAction, KitBadge, KitCoverage, KitFacts,
    KitPresence, KitTone,
};
use crate::app::state::settings::general::SettingsSection;
use crate::app::state::settings::recovery_alerts::RecoveryAlerts;
use crate::app::state::settings::recovery_kit::{
    connect_refusal_line, ConnectCopyControl, RecoveryKit,
};
use crate::app::view::dashboard;
use crate::app::view::message::*;
use crate::app::view::settings::page;
use crate::app::view::shared::kit_badge as kit_badge_view;
use crate::chain::ChainId;
use crate::services::coincube::{RecoveryKitStatus, VaultMemberRole};
use crate::services::fiat::{Currency, ALL_PRICE_SOURCES};
use crate::services::inheritance::EscrowTier;

pub const RECOVERY_ALERTS_VIEW_PLANS_ID: &str = "tenshu.settings.recovery-alerts.view-plans";
pub const ESCROW_VIEW_PLANS_ID: &str = "tenshu.settings.escrow.view-plans";

/// Render whichever settings sub-tab is active. The General and Recovery tabs
/// share `GeneralSettingsState`; this dispatches on the section discriminator.
#[allow(clippy::too_many_arguments)]
pub fn settings_content_section<'a>(
    section: SettingsSection,
    menu: &'a Menu,
    cache: &'a cache::Cache,
    new_price_setting: &'a PriceSetting,
    new_unit_setting: &'a UnitSetting,
    currencies_list: &'a [Currency],
    show_direction_badges: bool,
    saved: bool,
    backup_state: &'a crate::app::state::settings::general::BackupSeedState,
    backup_pin: &'a crate::pin_input::PinInput,
    backup_mnemonic: Option<&'a [String]>,
    advanced_open: bool,
    recovery_kit: Option<&'a RecoveryKit>,
    recovery_alerts: Option<&'a RecoveryAlerts>,
    name_input: Option<&'a str>,
    confirm_checks_off: bool,
) -> Element<'a, Message> {
    match section {
        SettingsSection::General => general_section(
            menu,
            cache,
            new_price_setting,
            new_unit_setting,
            currencies_list,
            show_direction_badges,
            saved,
            name_input,
        ),
        SettingsSection::PaymentChecks => {
            payment_checks_section(menu, cache, saved, confirm_checks_off)
        }
        SettingsSection::DataExports => data_exports_section(menu, cache),
        SettingsSection::Recovery => recovery_section(
            menu,
            cache,
            backup_state,
            backup_pin,
            backup_mnemonic,
            advanced_open,
            recovery_kit,
            recovery_alerts,
        ),
    }
}

/// Cube display preferences. Each control keeps its existing persistence path:
/// Cube amount settings save per Cube, while direction badges save per device.
#[allow(clippy::too_many_arguments)]
fn general_section<'a>(
    menu: &'a Menu,
    cache: &'a cache::Cache,
    new_price_setting: &'a PriceSetting,
    new_unit_setting: &'a UnitSetting,
    currencies_list: &'a [Currency],
    show_direction_badges: bool,
    saved: bool,
    name_input: Option<&'a str>,
) -> Element<'a, Message> {
    dashboard(
        menu,
        cache,
        display_content(
            cache,
            new_price_setting,
            new_unit_setting,
            currencies_list,
            show_direction_badges,
            saved,
            name_input,
        ),
    )
}

pub const CUBE_NAME_ID: &str = "tenshu.settings.cube-name";
pub const MARK_REGENERATE_ID: &str = "tenshu.settings.mark-regenerate";
pub const MARK_BACK_ID: &str = "tenshu.settings.mark-back";
/// The Style row's tiles, one per [`CubeMarkStyle`], in [`CubeMarkStyle::ALL`]
/// order.
pub const MARK_STYLE_IDS: [&str; 3] = [
    "tenshu.settings.mark-style-rings",
    "tenshu.settings.mark-style-crest",
    "tenshu.settings.mark-style-grid",
];

/// The Display & appearance groups (`#h-amt`, `#h-id`).
pub(crate) fn display_content<'a>(
    cache: &'a cache::Cache,
    new_price_setting: &'a PriceSetting,
    new_unit_setting: &'a UnitSetting,
    currencies_list: &'a [Currency],
    show_direction_badges: bool,
    saved: bool,
    name_input: Option<&'a str>,
) -> Element<'a, Message> {
    let amounts = Column::new()
        .push(page::rule())
        .push(amounts_and_currency(
            new_unit_setting,
            cache.display_mode,
            cache.fiat_toggle_allowed(),
            new_price_setting,
            currencies_list,
            cache.fiat_chain.is_blake2b(),
            show_direction_badges,
        ))
        .push(page::saved_line(saved));

    let name = name_input.unwrap_or(cache.cube_name.as_str());
    let mut name_row = page::row(localized_copy("Cube name")).description(localized_copy(
        "Saved when you press Return or leave the field.",
    ));
    if let Some((kind, copy)) = cube_name_status(&cache.cube_name, cache.cube_name_sync, name_input)
    {
        name_row = name_row.line(page::status(kind, localized_copy(copy)));
    }
    let name_row = name_row.control(
        Container::new(
            coincube_ui::component::design::text_field(
                CUBE_NAME_ID,
                "Cube name",
                name,
                Message::FocusAction,
            )
            .hide_label()
            .size(coincube_ui::component::design::FieldSize::Compact)
            .width(Length::Fixed(280.0))
            .on_input(|value| SettingsMessage::CubeNameEdited(value).into())
            .on_submit(SettingsMessage::CubeNameSubmitted(name.to_owned()).into()),
        )
        .width(Length::Fixed(280.0)),
    );

    let mut identity_rows = vec![name_row.into(), avatar_row(cache)];
    identity_rows.extend(style_row(cache));
    let identity = Column::new()
        .width(Length::Fill)
        .push(page::rows(identity_rows));

    Column::new()
        .width(Length::Fill)
        .push(page::group(
            localized_copy("Amounts & currency"),
            None,
            amounts,
        ))
        .push(page::group(localized_copy("Cube identity"), None, identity))
        .into()
}

/// The status line under the Cube name field: a save in flight or a failed
/// save first (the field still holds the submitted text until the save
/// lands), then an unsaved edit, then how far the last rename got (this
/// device, then Connect). `None` until the name is edited or renamed this
/// session.
pub(crate) fn cube_name_status(
    saved_name: &str,
    sync: cache::CubeNameSync,
    name_input: Option<&str>,
) -> Option<(page::Status, &'static str)> {
    use cache::CubeNameSync;
    let typed = name_input.map(str::trim).unwrap_or_default();
    let unsaved = !typed.is_empty() && typed != saved_name;
    Some(match sync {
        CubeNameSync::Saving => (page::Status::Busy, "Saving…"),
        CubeNameSync::SaveFailed => (page::Status::Bad, "Couldn't save the Cube name."),
        _ if unsaved => (page::Status::Warn, "Not saved yet. Press Return to save."),
        CubeNameSync::Idle => return None,
        CubeNameSync::Syncing => (
            page::Status::Busy,
            "Saved on this device. Syncing to Connect…",
        ),
        CubeNameSync::Synced => (page::Status::Ok, "Saved and synced to Connect."),
        CubeNameSync::LocalOnly => (page::Status::Ok, "Saved on this device."),
        // The Launcher's catch-up re-sends unsynced renames when it signs
        // in to Connect, which happens when COINCUBE opens.
        CubeNameSync::SyncFailed => (
            page::Status::Warn,
            "Saved on this device. Connect will sync it next time you open COINCUBE.",
        ),
    })
}

/// The line the Avatar row shows when a registered Cube has no Connect
/// session: the server's number wins at the next sign-in (D-R2), so the
/// buttons are disabled rather than offering a local change.
pub(crate) const MARK_SIGN_IN_LINE: &str = "Sign in to Connect to change this Cube's mark.";
/// The line the Avatar row shows when Connect has a row for the Cube but its
/// registration failed this session, so the mark cannot be changed yet.
pub(crate) const MARK_UNCONFIRMED_LINE: &str = "Connect hasn't confirmed this Cube yet.";
/// The line the Avatar row shows when the set call failed. One line for every
/// failure, Connect's duress refusal included.
pub(crate) const MARK_FAILED_LINE: &str = "Couldn't change the mark. Nothing was changed.";

/// The Avatar row: the Cube's 48px mark in its chosen style and, for the
/// Cube's owner, Regenerate and (above 0) Back. Each sets the mark number to
/// one more or one less, within the chosen style; the App decides whether
/// that goes through Connect or stays on this device
/// (`cache::CubeMarkAccess`).
pub(crate) fn avatar_row<'a>(cache: &'a cache::Cache) -> Element<'a, Message> {
    use cache::{CubeMarkAccess, CubeMarkChange};
    let tile: Element<'a, Message> =
        cube_mark::cube_mark(cache.cube_mark_style, cache.cube_mark_seed.as_deref(), 48.0);
    let row = page::row(localized_copy("Avatar")).leading(tile);
    let access = cache.cube_mark_access;
    if access == CubeMarkAccess::NotOwner {
        return row.into();
    }
    let enabled = mark_change_enabled(cache);
    let variation = cache.cube_mark_variation;
    let mut row = match access {
        CubeMarkAccess::SignedOut => row.description(localized_copy(MARK_SIGN_IN_LINE)),
        CubeMarkAccess::Unconfirmed => row.description(localized_copy(MARK_UNCONFIRMED_LINE)),
        _ if matches!(cache.cube_mark_change, CubeMarkChange::Failed { .. }) => row.line(
            page::status(page::Status::Bad, localized_copy(MARK_FAILED_LINE)),
        ),
        _ => row,
    };
    if variation > 0 {
        row = row.control(page::button(
            MARK_BACK_ID,
            localized_copy("Back"),
            enabled.then_some(Message::CubeMark(CubeMarkIntent::Back)),
        ));
    }
    row.control(page::button(
        MARK_REGENERATE_ID,
        localized_copy("Regenerate"),
        (enabled && variation < crate::app::settings::MARK_VARIATION_MAX)
            .then_some(Message::CubeMark(CubeMarkIntent::Regenerate)),
    ))
    .into()
}

/// Whether the owner may change the mark right now: the same rule for
/// Regenerate, Back and Style (master plan D8 keeps CD3's rules).
fn mark_change_enabled(cache: &cache::Cache) -> bool {
    use cache::{CubeMarkAccess, CubeMarkChange};
    !matches!(cache.cube_mark_change, CubeMarkChange::Saving { .. })
        && matches!(
            cache.cube_mark_access,
            CubeMarkAccess::Connect | CubeMarkAccess::Local
        )
}

/// The Style row, for the Cube's owner only: three tiles, this Cube's own
/// mark drawn in Rings, Crest and Grid at 48 px with each style's name under
/// it, the current one selected (master plan D8). Choosing one keeps the
/// mark number. The tiles are disabled exactly when Regenerate is; the line
/// that says why sits on the Avatar row just above, so it is not repeated.
pub(crate) fn style_row<'a>(cache: &'a cache::Cache) -> Option<Element<'a, Message>> {
    if cache.cube_mark_access == cache::CubeMarkAccess::NotOwner {
        return None;
    }
    let enabled = mark_change_enabled(cache);
    let tiles = CubeMarkStyle::ALL
        .iter()
        .copied()
        .zip(MARK_STYLE_IDS.iter().copied())
        .fold(Row::new().spacing(8), |tiles, (style, id)| {
            tiles.push(style_tile(cache, style, id, enabled))
        });
    Some(page::row(localized_copy("Style")).control(tiles).into())
}

/// One Style tile: the Cube's mark in `style`, its name under it, outlined
/// in the accent when it is the Cube's style.
fn style_tile<'a>(
    cache: &'a cache::Cache,
    style: CubeMarkStyle,
    id: &'static str,
    enabled: bool,
) -> Element<'a, Message> {
    let selected = cache.cube_mark_style == style;
    let content = Column::new()
        .width(Length::Fill)
        .spacing(6)
        .align_x(Alignment::Center)
        .push(cube_mark::cube_mark(
            style,
            cache.cube_mark_seed.as_deref(),
            48.0,
        ))
        .push(
            iced::widget::text(localized_copy(style.name()))
                .size(13)
                .font(if selected {
                    coincube_ui::font::SEMIBOLD
                } else {
                    coincube_ui::font::REGULAR
                }),
        );
    coincube_ui::widget::action::Action::new(id, content, Message::FocusAction)
        .style(move |theme, status| theme::design::control::choice_chip(theme, status, selected))
        .width(Length::Fixed(84.0))
        .padding([10.0, 8.0])
        .focus_radius(8.0)
        .on_press_maybe(enabled.then_some(Message::CubeMark(CubeMarkIntent::Style(style))))
        .into()
}

fn payment_checks_section<'a>(
    menu: &'a Menu,
    cache: &'a cache::Cache,
    saved: bool,
    confirming_off: bool,
) -> Element<'a, Message> {
    let enabled = crate::services::branta::enabled();
    let mut rows: Vec<Element<'a, Message>> = vec![page::row("Check payment requests")
        .control(
            toggle(CHECKS_TOGGLE_ID, enabled, Message::FocusAction).on_toggle(move |on| {
                if on {
                    SettingsMessage::ToggleRecipientIdentityChecks(true).into()
                } else {
                    SettingsMessage::AskRecipientChecksOff.into()
                }
            }),
        )
        .into()];
    if confirming_off && enabled {
        rows.push(
            Column::new()
                .push(page::note(
                    Tone::Warn,
                    Row::new()
                        .spacing(4)
                        .push(
                            text(localized_copy("Turn off recipient checks?"))
                                .size(13)
                                .font(coincube_ui::font::SEMIBOLD),
                        )
                        .push(text(localized_copy("Sends will skip the identity check.")).size(13))
                        .wrap(),
                    Some(
                        Row::new()
                            .spacing(8)
                            .push(page::primary(
                                CHECKS_OFF_CONFIRM_ID,
                                localized_copy("Turn off"),
                                Some(SettingsMessage::ToggleRecipientIdentityChecks(false).into()),
                            ))
                            .push(page::button(
                                CHECKS_OFF_CANCEL_ID,
                                localized_copy("Cancel"),
                                Some(SettingsMessage::CancelRecipientChecksOff.into()),
                            ))
                            .into(),
                    ),
                ))
                .push(Space::new().height(Length::Fixed(12.0)))
                .into(),
        );
    }
    rows.push(
        page::row(localized_copy("Strict mode"))
            .description(localized_copy(
                "Strict mode does not share the plaintext destination or payment amount. \
                 Branta can still observe lookup timing and your network connection.",
            ))
            .line(page::link(
                BRANTA_PRIVACY_ID,
                localized_copy("Branta privacy information"),
                Message::OpenUrl("https://branta.pro/your-data".into()),
            ))
            .control(page::status(page::Status::Ok, localized_copy("Always on")))
            .top()
            .into(),
    );
    let content = Column::new()
        .width(Length::Fill)
        .push(page::group(
            localized_copy("Recipient checks"),
            Some("Before you send, COINCUBE Desktop asks Branta whether it can identify the recipient. This applies to every Cube on this device.".into()),
            page::rows(rows),
        ))
        .push(page::caption(
            "A check never guarantees who the recipient is. Recipients Branta can\u{2019}t identify show as \u{201c}Not identified\u{201d}.",
        ))
        .push(page::saved_line(saved));
    dashboard(menu, cache, content)
}

pub const CHECKS_TOGGLE_ID: &str = "tenshu.settings.checks.toggle";
pub const CHECKS_OFF_CONFIRM_ID: &str = "tenshu.settings.checks.off";
pub const CHECKS_OFF_CANCEL_ID: &str = "tenshu.settings.checks.off-cancel";
pub const BRANTA_PRIVACY_ID: &str = "tenshu.settings.checks.branta-privacy";

fn recovery_kit_route() -> Menu {
    Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Recovery))
}

/// A Vault's data exports, including an imported Vault's, live in Vault
/// Settings → Data & exports.
fn vault_data_route(cache: &cache::Cache) -> Option<Menu> {
    (cache.has_vault || cache.has_imported_bitcoin).then_some(Menu::Vault(VaultSubMenu::Settings(
        Some(SettingsOption::ImportExport),
    )))
}

fn data_exports_section<'a>(menu: &'a Menu, cache: &'a cache::Cache) -> Element<'a, Message> {
    let vault_detail = if cache.has_vault || cache.has_imported_bitcoin {
        "Exported per Vault."
    } else {
        "No Vault in this Cube."
    };

    let rows = page::rows([
        page::row(localized_copy("Recovery Kit"))
            .description(localized_copy("Managed in Backup & protection."))
            .control(page::button(
                DATA_BACKUP_ID,
                localized_copy("Open Backup & protection"),
                Some(Message::Menu(recovery_kit_route())),
            ))
            .into(),
        page::row(localized_copy("Vault files and records"))
            .description(vault_detail)
            .control(page::button(
                DATA_VAULT_ID,
                localized_copy("Open Vault data"),
                vault_data_route(cache).map(Message::Menu),
            ))
            .into(),
    ]);
    // No heading: it would only repeat the tab name.
    dashboard(
        menu,
        cache,
        Column::new()
            .width(Length::Fill)
            .push(Space::new().height(Length::Fixed(page::GROUP_GAP)))
            .push(rows),
    )
}

pub const DATA_BACKUP_ID: &str = "tenshu.settings.data.backup";
pub const DATA_VAULT_ID: &str = "tenshu.settings.data.vault";

/// Backup tab: the Recovery Kit, Advanced under it (the recovery phrase and
/// the Vault descriptor) and Vault Recovery Alerts. An open recovery phrase
/// step takes over the page.
#[allow(clippy::too_many_arguments)]
fn recovery_section<'a>(
    menu: &'a Menu,
    cache: &'a cache::Cache,
    backup_state: &'a crate::app::state::settings::general::BackupSeedState,
    backup_pin: &'a crate::pin_input::PinInput,
    backup_mnemonic: Option<&'a [String]>,
    advanced_open: bool,
    recovery_kit: Option<&'a RecoveryKit>,
    recovery_alerts: Option<&'a RecoveryAlerts>,
) -> Element<'a, Message> {
    // An open recovery phrase step takes over the page, so the flow stays
    // focused.
    if let Some(step) =
        super::advanced::phrase_step(backup_state, backup_pin, backup_mnemonic, cache.chain())
    {
        return dashboard(menu, cache, Column::new().spacing(20).push(step));
    }

    dashboard(
        menu,
        cache,
        recovery_overview(cache, advanced_open, recovery_kit, recovery_alerts),
    )
}

/// The overview body is separate from the shell so synthetic captures exercise
/// the production rows without mounting a second scrolling dashboard.
fn recovery_overview<'a>(
    cache: &'a cache::Cache,
    advanced_open: bool,
    recovery_kit: Option<&'a RecoveryKit>,
    recovery_alerts: Option<&'a RecoveryAlerts>,
) -> Element<'a, Message> {
    // The Recovery Kit row comes first. Its action is the page's one accent
    // button when it has one; Advanced under it has none.
    let kit = recovery_kit.map(|rk| recovery_kit_row(cache, rk).0);

    let mut col = Column::new().width(Length::Fill);
    if let Some(notice) = cache.unswept_recovery_notice() {
        col = col.push(page::note(
            Tone::Muted,
            page::muted(localized_copy(notice)),
            None,
        ));
    }
    if let Some(kit) = kit {
        col = col.push(page::group(
            localized_copy("Backup methods"),
            None,
            page::rows([kit]),
        ));
    }
    col = col.push(super::advanced::section(cache, advanced_open));

    let path_row = if cache.has_inheritance_vault() {
        page::row(localized_copy("Recovery path"))
            .description(localized_copy(
                "Review the Vault's recovery spending path and timelocks in its tools.",
            ))
            .control(page::button(
                RECOVERY_TOOLS_ID,
                localized_copy("Open recovery tools"),
                Some(Message::Menu(Menu::Vault(VaultSubMenu::Recovery))),
            ))
    } else if cache.has_vault {
        page::row(localized_copy("Recovery path"))
            .description(localized_copy("An imported Vault has no recovery path."))
            .control(page::status(
                page::Status::Off,
                localized_copy("Not applicable"),
            ))
    } else {
        page::row(localized_copy("Recovery path"))
            .description(localized_copy("No Vault in this Cube."))
            .control(page::status(
                page::Status::Off,
                localized_copy("Not applicable"),
            ))
    };
    let mut path_rows = vec![path_row.into()];
    let mut alerts_controls = None;
    if let Some(ra) = recovery_alerts {
        path_rows.push(recovery_alerts_row(ra, cache.has_inheritance_vault()));
        if ra.managing
            && cache.has_inheritance_vault()
            && ra.entitled
            && !ra.no_vault
            && ra.status.is_some()
        {
            let spark = crate::app::features::spark(cache.chain()).is_available();
            alerts_controls = Some(recovery_alerts_card(ra, spark));
        }
    }
    let mut path = Column::new()
        .width(Length::Fill)
        .push(page::rows(path_rows));
    if let Some(controls) = alerts_controls {
        path = path.push(page::disclosure_body([controls]));
    }
    col = col.push(page::group(
        localized_copy("Vault recovery path"),
        Some(localized_copy("Spending, not backup. A backup never unlocks it.").into()),
        path,
    ));

    col.into()
}

pub const KIT_PRIMARY_ID: &str = "tenshu.settings.backup.kit";
pub const KIT_FILE_ID: &str = "tenshu.settings.backup.kit-file";
pub const KIT_REMOVE_ID: &str = "tenshu.settings.backup.kit-remove";
pub const KIT_CONNECT_ID: &str = "tenshu.settings.backup.kit-connect";
pub const RECOVERY_TOOLS_ID: &str = "tenshu.settings.backup.recovery-tools";
pub const ALERTS_MANAGE_ID: &str = "tenshu.settings.backup.alerts";

/// Secondary action that starts the local `.cubekit` file wizard directly
/// when Connect status is unavailable, stale, or signed out (CDSK-13).
fn local_kit_file_button(imported_state_unknown: bool) -> Element<'static, Message> {
    page::button(
        KIT_FILE_ID,
        CopyText::KitSaveFile.get(),
        (!imported_state_unknown)
            .then_some(SettingsMessage::RecoveryKit(RecoveryKitMessage::StartFile).into()),
    )
}

/// What this device has recorded about the Cube's kits, from the cache's
/// mirror of `settings.json`. The same record as
/// `CubeSettings::device_kit_record`, so Settings and the Launcher read it
/// alike.
pub(crate) fn device_kit_record(cache: &cache::Cache) -> DeviceKitRecord<'_> {
    DeviceKitRecord {
        password_kit: cache.recovery_kit_password_backed_up,
        creation_kit: cache.created_with_recovery_kit,
        passkey_cube: cache.passkey_cube,
        // Registered when settings.json was last read, or since: this
        // session knows the Cube's id on Connect.
        connect_registered: cache.connect_registered || cache.current_cube_server_id.is_some(),
        password_descriptor: cache
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .as_deref(),
        phone_descriptor: cache
            .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
            .as_deref(),
        connect: cache.recovery_kit_connect_holds,
        file: cache.recovery_kit_file.as_ref(),
        // Not mirrored: Settings compares digests with the live Vault.
        vault_fingerprint: None,
    }
}

/// The Recovery Kit row (`#recovery-kit`): the badge and its (i) beside the
/// label, one line under it, what protects the kit below, and the action for
/// its state. Also returns whether that action is drawn as the accent button.
pub(crate) fn recovery_kit_row<'a>(
    cache: &'a cache::Cache,
    rk: &'a RecoveryKit,
) -> (Element<'a, Message>, bool) {
    let has_vault = cache.has_vault || cache.has_imported_bitcoin;
    let live = cache.current_descriptor_fingerprint.as_deref();
    let overview = backup_overview(rk.status.as_ref());
    let drift = descriptor_drift(
        live,
        overview.password.map(|m| m.descriptor).unwrap_or(false),
        cache
            .recovery_kit_last_backed_up_descriptor_fingerprint
            .as_deref(),
        overview.keychain.map(|m| m.descriptor).unwrap_or(false),
        cache
            .recovery_kit_last_backed_up_keychain_descriptor_fingerprint
            .as_deref(),
    );
    // The badge never waits for Connect: without its answer it reads this
    // device's own record, as the Launcher does.
    let facts = settings_kit_facts(
        has_vault,
        live,
        rk.status.as_ref().map(|_| &overview),
        &drift,
        &device_kit_record(cache),
        rk.status_loading,
    );
    let imported_state_unknown = cache.has_imported_bitcoin && live.is_none();
    let row = kit_row_head(&facts);
    if !cache.connect_authenticated && !cache.restorable_connect_session {
        let row = row
            .line(page::status(
                page::Status::Unknown,
                localized_copy("Sign in required"),
            ))
            .control(page::button(
                KIT_PRIMARY_ID,
                localized_copy("Sign in"),
                Some(Message::OpenConnectSignIn),
            ))
            .control(local_kit_file_button(imported_state_unknown));
        return (row.into(), false);
    }
    if let Some((label, action)) = unregistered_cube_action(cache) {
        let row = row
            .line(page::status(
                page::Status::Unknown,
                localized_copy("Reconnect required"),
            ))
            .control(page::button(KIT_PRIMARY_ID, label, Some(action)))
            .control(local_kit_file_button(imported_state_unknown));
        return (row.into(), false);
    }
    recovery_kit_card(
        has_vault,
        rk.status.as_ref(),
        rk.status_loading,
        rk.status_stale,
        drift,
        imported_state_unknown,
        kit_badge(facts),
        rk.connect_copy_control(&crate::app::settings::network_to_api_string(cache.chain())),
        cache.chain(),
        row,
    )
}

/// The Connect copy's refused line (`.st.refusal`): the Off glyph and muted
/// text that wraps inside the label column, the glyph on its first line.
fn refusal_line<'a>(line: String) -> Element<'a, Message> {
    let (_, tone) = page::status_glyph(page::Status::Off);
    let style = move |t: &theme::Theme| theme::design::text::tone(t, tone);
    Row::new()
        .spacing(6)
        .align_y(Alignment::Start)
        .push(coincube_ui::icon::dash_circle_icon().size(16).style(style))
        .push(
            iced::widget::text(line)
                .size(13)
                .font(coincube_ui::font::MEDIUM)
                .width(Length::Fill)
                .style(style),
        )
        .into()
}

/// The badge facts for Settings › Cube › Backup & protection.
///
/// `connect` is Connect's answer, `None` until it has given one (signed out,
/// still loading, or the request failed). With it, a kit is a copy that
/// holds the seed, and a Connect copy covers the Vault when it also holds a
/// descriptor that has not drifted from the live Vault, so a live drift
/// outranks whatever was reconciled. Without it, this device's own record
/// stands in, read the way the Launcher reads it ([`DeviceKitRecord::facts`]).
/// A kit file is always judged from the record. Every saved digest goes
/// through the existing drift rule ([`method_descriptor_drift`]): only a
/// known, different live descriptor counts as a change.
///
/// `checking` is a status request in flight. While it is, a Cube with no
/// record either way is not checked yet rather than without a kit: the
/// answer is seconds away, and "No kit" would be a guess.
pub(crate) fn settings_kit_facts(
    has_vault: bool,
    live: Option<&str>,
    connect: Option<&BackupOverview>,
    drift: &DescriptorDrift,
    device: &DeviceKitRecord<'_>,
    checking: bool,
) -> KitFacts {
    let is_current = |saved: &str| !method_descriptor_drift(true, live, Some(saved));
    let Some(overview) = connect else {
        let mut facts = device.facts(has_vault, is_current);
        if checking && facts.kit == KitPresence::Absent && device.connect.is_none() {
            facts.kit = KitPresence::Unknown;
        }
        return facts;
    };
    // The file alone, judged as the record judges it.
    let file = DeviceKitRecord {
        file: device.file,
        vault_fingerprint: device.vault_fingerprint,
        ..Default::default()
    }
    .coverage(is_current);
    let methods = [
        (overview.password, drift.password),
        (overview.keychain, drift.keychain),
    ];
    let holds_vault = |(method, _): &(Option<MethodBackup>, bool)| method_holds_vault(*method);
    let coverage = if file == KitCoverage::Covered || methods.iter().any(|m| holds_vault(m) && !m.1)
    {
        KitCoverage::Covered
    } else if file == KitCoverage::Changed || methods.iter().any(|m| holds_vault(m) && m.1) {
        KitCoverage::Changed
    } else {
        KitCoverage::NotCovered
    };
    let connect_holds = overview.connect_holds();
    let seeded = matches!(
        connect_holds,
        ConnectKitHolds::Seed | ConnectKitHolds::SeedAndDescriptor
    );
    KitFacts {
        on_this_device: true,
        kit: if seeded || device.file.is_some() {
            KitPresence::Present
        } else {
            KitPresence::Absent
        },
        has_vault,
        coverage,
        descriptor_without_seed: device.file.is_none()
            && connect_holds == ConnectKitHolds::DescriptorOnly,
    }
}

/// Whether a Connect copy holds a wallet descriptor beside the seed: what it
/// takes for that copy to bring back the Vault.
fn method_holds_vault(method: Option<MethodBackup>) -> bool {
    method.is_some_and(|m| m.seed && m.descriptor)
}

/// The head of the Recovery Kit row: the label, the badge with its (i), and
/// the one line that says what the kits hold or what is missing.
fn kit_row_head<'a>(facts: &KitFacts) -> page::PageRow<'a, Message> {
    let badge = kit_badge(*facts);
    let row = page::row(localized_copy("Recovery Kit")).accessory(
        Row::new()
            .spacing(6)
            .align_y(Alignment::Center)
            .push(kit_badge_view::badge(badge))
            .push(kit_badge_view::tip(CopyText::KitBadgeSettingsTip.get())),
    );
    let Some(line) = facts.settings_line() else {
        return row;
    };
    // Red for no kit, amber for a Vault no kit covers, muted otherwise.
    let line = match badge.tone() {
        tone @ (KitTone::Bad | KitTone::Warn) => page::muted(line)
            .style(move |t| theme::design::text::tone(t, kit_badge_view::tone(tone))),
        _ => page::muted(line),
    };
    row.line(Container::new(line).max_width(560))
}

/// The Recovery alerts row: eligibility and state beside the label, with
/// "Manage alerts" opening the alerts controls beneath the rows.
fn recovery_alerts_row<'a>(ra: &'a RecoveryAlerts, has_vault: bool) -> Element<'a, Message> {
    let manage = |label: &'static str| {
        page::button(
            ALERTS_MANAGE_ID,
            if ra.managing { "Close" } else { label },
            Some(SettingsMessage::RecoveryAlerts(RecoveryAlertsMessage::ToggleManage).into()),
        )
    };
    let row = page::row(localized_copy("Recovery alerts"));
    let row = if !has_vault || ra.no_vault {
        row.accessory(page::status(
            page::Status::Off,
            localized_copy("Not applicable"),
        ))
        .description(localized_copy(
            "Needs a Vault with a recovery path, registered with Connect.",
        ))
    } else if !ra.entitled {
        row.accessory(page::status(
            page::Status::Off,
            localized_copy("Not included"),
        ))
        .description(localized_copy("Not in your plan. Verified by Connect."))
        .control(page::button(
            RECOVERY_ALERTS_VIEW_PLANS_ID,
            localized_copy("Compare plans"),
            Some(Message::OpenPlanBillingFrom(RECOVERY_ALERTS_VIEW_PLANS_ID)),
        ))
    } else if ra.loading && ra.status.is_none() {
        row.accessory(page::status(
            page::Status::Busy,
            localized_copy("Checking…"),
        ))
        .description(localized_copy("Still checking. No plan change implied."))
    } else if ra.status.is_none() {
        row.accessory(page::status(
            page::Status::Unknown,
            localized_copy("Eligibility unknown"),
        ))
        .description(localized_copy("Sign in to Connect to check eligibility."))
    } else if ra.alerts_on() {
        row.accessory(page::status(page::Status::Ok, localized_copy("On")))
            .description(localized_copy(
                "Alerts your recovery contacts when the path opens.",
            ))
            .control(manage("Manage alerts"))
    } else {
        row.accessory(page::status(page::Status::Off, localized_copy("Off")))
            .description(localized_copy(
                "Your keyholders are not alerted when the path opens.",
            ))
            .control(manage("Manage alerts"))
    };
    row.into()
}

/// Refresh this Cube tab's Connect panel directly. The shell's sign-in intent
/// opens an account-wide sheet and may navigate to Launcher instead.
fn unregistered_cube_action(cache: &cache::Cache) -> Option<(&'static str, Message)> {
    if cache.current_cube_server_id.is_some() {
        None
    } else if cache.connect_authenticated {
        Some((
            "Retry Cube connection",
            Message::ConnectCube(ConnectCubeMessage::RetryRegistration),
        ))
    } else if cache.restorable_connect_session {
        Some((
            "Restore Connect session",
            Message::ConnectAccount(ConnectAccountMessage::Init),
        ))
    } else {
        None
    }
}

/// Vault Recovery Alerts card. Two independent controls backed by two server
/// records: the **Recovery alerts** toggle (monitoring; not Estate-gated) and
/// the **What keyholders can recover** escrow selector (Estate-gated). The
/// keyholder list lives under the alerts toggle (it's who alerts notify). See
/// `PLAN-recovery-alerts-cleanup.md` PR 2.
/// `spark`: whether this Cube's network has Spark, for the Full Cube copy.
fn recovery_alerts_card<'a>(ra: &'a RecoveryAlerts, spark: bool) -> Element<'a, Message> {
    let alerts_on = ra.alerts_on();
    let busy = ra.submitting;
    let mut body = Column::new().spacing(0).width(Length::Fill);

    // ── Control 1: the Recovery alerts toggle (monitoring on/off) ──────────
    body = body.push(
        page::row(localized_copy("Recovery alerts"))
            .description(localized_copy(
                "Let COINCUBE watch the chain and alert your keyholders when a recovery path \
                 for this Vault opens.",
            ))
            .control(
                toggle(ALERTS_TOGGLE_ID, alerts_on, Message::FocusAction).on_toggle_maybe(
                    (!busy).then_some(|on| {
                        SettingsMessage::RecoveryAlerts(RecoveryAlertsMessage::ToggleAlerts(on))
                            .into()
                    }),
                ),
            ),
    );
    // The C4 disclosure — stated plainly, no euphemisms.
    if alerts_on {
        body = body.push(page::caption(localized_copy(
            "When on, COINCUBE learns only the block height at which this Vault's recovery \
             window opens and that this desktop checked in — never your addresses or balances.",
        )));
    }

    // Residual nudge (PR 3): with keyholders present but alerts off, they'd
    // never be told when the recovery window opens.
    if !alerts_on && !ra.recipients.notified.is_empty() {
        body = body.push(page::note(
            Tone::Warn,
            page::muted(localized_copy(
                "Your keyholders will NOT be alerted when this Vault's recovery window opens. \
                 Turn on Recovery alerts to fix this.",
            )),
            None,
        ));
    }

    // Inline confirm for turning alerts off. Never silent: when a recovery kit
    // is escrowed, the confirm discloses that it will be deleted too (escrow
    // can't outlive alerts).
    if ra.confirming_alerts_off {
        let warning = if ra.has_escrow() {
            "Turn off recovery alerts? COINCUBE will stop watching for this Vault's recovery \
             window. This also deletes the encrypted recovery kit currently stored for your \
             keyholders — they'll no longer be able to recover this Vault."
        } else {
            "Turn off recovery alerts? COINCUBE will stop watching for this Vault's recovery \
             window, so your keyholders won't be alerted when it opens."
        };
        body = body.push(page::note(
            Tone::Bad,
            text(localized_copy(warning)).size(13),
            Some(
                Row::new()
                    .spacing(8)
                    .push(page::primary(
                        ALERTS_OFF_CONFIRM_ID,
                        localized_copy("Turn off"),
                        (!busy).then_some(
                            SettingsMessage::RecoveryAlerts(
                                RecoveryAlertsMessage::ConfirmAlertsOff,
                            )
                            .into(),
                        ),
                    ))
                    .push(page::button(
                        ALERTS_OFF_CANCEL_ID,
                        localized_copy("Cancel"),
                        Some(
                            SettingsMessage::RecoveryAlerts(RecoveryAlertsMessage::CancelAlertsOff)
                                .into(),
                        ),
                    ))
                    .into(),
            ),
        ));
    }

    // The keyholder list belongs to alerts (who'd be notified).
    if alerts_on {
        body = body.push(notified_keyholders_row(ra));
    }

    // ── Control 2: the escrow selector (what keyholders can recover) ───────
    body = body.push(
        page::row(localized_copy("What keyholders can recover"))
            .line(escrow_selector(ra, alerts_on, busy, spark))
            .top(),
    );

    if let Some(err) = ra.error.as_deref() {
        body = body.push(page::caption(coincube_ui::locale::notice(err.to_owned())));
    }

    body.into()
}

pub const ALERTS_TOGGLE_ID: &str = "tenshu.settings.alerts.toggle";
pub const ALERTS_OFF_CONFIRM_ID: &str = "tenshu.settings.alerts.off";
pub const ALERTS_OFF_CANCEL_ID: &str = "tenshu.settings.alerts.off-cancel";
pub const ESCROW_PIN_ID: &str = "tenshu.settings.escrow.pin";
pub const ESCROW_CONFIRM_ID: &str = "tenshu.settings.escrow.confirm";
pub const ESCROW_CANCEL_ID: &str = "tenshu.settings.escrow.cancel";

/// The "What keyholders can recover" escrow selector — Estate-gated (locked
/// affordance when the account lacks the `inheritanceEscrow` entitlement). The
/// tier is server-derived; picking Vault only / Full Cube auto-enables alerts.
fn escrow_selector<'a>(
    ra: &'a RecoveryAlerts,
    alerts_on: bool,
    busy: bool,
    spark: bool,
) -> Element<'a, Message> {
    // Locked affordance when the account can't escrow a recovery kit.
    if !ra.escrow_entitled {
        return page::note(
            Tone::Muted,
            Column::new()
                .spacing(2)
                .push(
                    text(localized_copy(
                        "An encrypted recovery kit for your keyholders is part of the Estate plan.",
                    ))
                    .size(13),
                )
                .push(page::muted(localized_copy(
                    "Recovery alerts above still work on your current plan.",
                ))),
            Some(page::button(
                ESCROW_VIEW_PLANS_ID,
                localized_copy("View plans"),
                Some(Message::OpenPlanBillingFrom(ESCROW_VIEW_PLANS_ID)),
            )),
        );
    }

    // `None` = escrow is on but this device can't tell which tier (older API
    // that doesn't report `escrowedArtifacts`). While collecting the PIN for a
    // Full-Cube enrolment, highlight Full Cube to match the copy below.
    let escrow_tier = ra.escrow_tier();
    let display_tier = if ra.awaiting_pin {
        Some(EscrowTier::FullCube)
    } else {
        escrow_tier
    };

    // Every tier stays pressable unless a change is in flight; re-selecting
    // the known current tier is a no-op in `SelectEscrow`.
    let selector = segmented(
        [
            segment(
                "tenshu.settings.escrow.off",
                EscrowTier::Off,
                localized_copy("Nothing"),
            ),
            segment(
                "tenshu.settings.escrow.vault",
                EscrowTier::VaultOnly,
                localized_copy("Vault only"),
            ),
            segment(
                "tenshu.settings.escrow.full",
                EscrowTier::FullCube,
                localized_copy("Full Cube"),
            ),
        ],
        display_tier,
        Message::FocusAction,
    )
    .size(SegmentSize::Compact)
    .plain()
    .on_select_maybe((!busy).then_some(|tier| {
        SettingsMessage::RecoveryAlerts(RecoveryAlertsMessage::SelectEscrow(tier)).into()
    }));

    let mut col = Column::new()
        .spacing(6)
        .push(Space::new().height(Length::Fixed(4.0)))
        .push(selector)
        .push(Container::new(text(escrow_copy(display_tier, spark)).size(13)).max_width(560));

    // Auto-enable disclosure: picking a kit while alerts are off turns them on.
    if !alerts_on {
        col = col.push(page::muted(localized_copy(
            "Choosing Vault only or Full Cube also turns Recovery alerts on.",
        )));
    }

    // Full-Cube re-confirms the PIN before exporting the seed into escrow.
    if ra.awaiting_pin {
        col = col
            .push(Space::new().height(Length::Fixed(8.0)))
            .push(
                text(localized_copy(
                    "Enter your PIN to include this Cube's seed in the encrypted recovery kit.",
                ))
                .size(13)
                .font(coincube_ui::font::SEMIBOLD),
            )
            .push(
                coincube_ui::component::design::text_field(
                    ESCROW_PIN_ID,
                    "PIN",
                    ra.pin.as_str(),
                    Message::FocusAction,
                )
                .hide_label()
                .placeholder("PIN")
                .secure(true)
                .size(coincube_ui::component::design::FieldSize::Compact)
                .width(Length::Fixed(200.0))
                .on_input(|s| {
                    SettingsMessage::RecoveryAlerts(RecoveryAlertsMessage::EscrowPinChanged(
                        s.into(),
                    ))
                    .into()
                })
                .on_submit(
                    SettingsMessage::RecoveryAlerts(RecoveryAlertsMessage::ConfirmFullCube).into(),
                ),
            )
            .push(
                Row::new()
                    .spacing(8)
                    .push(page::primary(
                        ESCROW_CONFIRM_ID,
                        localized_copy("Confirm"),
                        (!busy).then_some(
                            SettingsMessage::RecoveryAlerts(RecoveryAlertsMessage::ConfirmFullCube)
                                .into(),
                        ),
                    ))
                    .push(page::button(
                        ESCROW_CANCEL_ID,
                        localized_copy("Cancel"),
                        Some(
                            SettingsMessage::RecoveryAlerts(RecoveryAlertsMessage::CancelFullCube)
                                .into(),
                        ),
                    )),
            );
    }

    col.into()
}

/// Plain-language trade-off for each escrow tier (no euphemisms — the
/// self-custody trust model demands it; see the ECIES decision record).
/// Everything is encrypted to the keyholders' own keys: COINCUBE can read
/// neither the descriptor nor the seed. `spark`: whether this Cube's network
/// has Spark, so Full Cube names only the wallets a restore can bring back.
fn escrow_copy(tier: Option<EscrowTier>, spark: bool) -> &'static str {
    match tier {
        // Escrow is on, but an older API doesn't report which tier — state that
        // honestly rather than assert (and possibly mis-state) descriptor-only
        // vs seed escrow.
        None => localized_copy(
            "A recovery kit is stored, but this device can't tell which kind (this server doesn't \
             report it). Reselect Vault only or Full Cube to confirm or change it, or Nothing to \
             remove it.",
        ),
        Some(EscrowTier::Off) => localized_copy(
            "Nothing — alerts only: your keyholders are told when the recovery window opens, but \
             no encrypted recovery kit is stored, so they can't recover this Vault themselves.",
        ),
        Some(EscrowTier::VaultOnly) => localized_copy(
            "Vault only: an encrypted copy of this Vault's descriptor is sealed to each \
             keyholder's own key — only they can open it, never COINCUBE. When the recovery \
             window opens, a keyholder recovers the watch-only Vault and sweeps the funds. The \
             seed is never escrowed.",
        ),
        Some(EscrowTier::FullCube) if spark => localized_copy(
            "Full Cube: seals this Cube's seed AND descriptor to each keyholder's own key. A \
             keyholder can restore the entire Cube — Spark and Vault. COINCUBE can never \
             read either; only the keyholder's key can. You'll re-confirm your PIN to include the \
             seed.",
        ),
        Some(EscrowTier::FullCube) => localized_copy(
            "Full Cube: seals this Cube's seed AND descriptor to each keyholder's own key. A \
             keyholder can restore the entire Cube, including its Vault. COINCUBE can never \
             read either; only the keyholder's key can. You'll re-confirm your PIN to include the \
             seed.",
        ),
    }
}

/// Which halves a single backup method holds. A method is "enabled" (in use)
/// when it holds at least one half; whether it's *complete* depends on the
/// Cube's shape (see [`method_complete`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MethodBackup {
    pub(crate) seed: bool,
    pub(crate) descriptor: bool,
}

/// One source of truth for "what's backed up, by which method" — the master
/// §definitions distilled into a per-method view the card (and, later, the
/// duress-vault-gate `CubeBackupCompleteness`) both read. `password` /
/// `keychain` are `Some` iff that method holds any restorable material (a
/// recipient without envelopes never counts — master F1). `last_updated` is
/// the later of the password kit's and the phone envelope's timestamps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackupOverview {
    /// Password-encrypted kit. `Some` ⇔ any password blob present.
    pub(crate) password: Option<MethodBackup>,
    /// Owner-keychain ("phone") envelopes. `Some` ⇔ any envelope kind present
    /// (`has_envelope`; never `has_recipient` alone — master F1).
    pub(crate) keychain: Option<MethodBackup>,
    /// `max(kit.updated_at, owner_self.updated_at)`, compared by parsed instant.
    pub(crate) last_updated: Option<String>,
}

impl BackupOverview {
    /// At least one method holds restorable material.
    pub(crate) fn any_enabled(&self) -> bool {
        self.password.is_some() || self.keychain.is_some()
    }

    /// What the copies on Connect hold, the password kit and the phone copy
    /// together. Says nothing about which descriptor: the status carries no
    /// digest of it. This is the answer the status load persists as
    /// `CubeSettings::recovery_kit_connect_holds`.
    pub(crate) fn connect_holds(&self) -> ConnectKitHolds {
        let seed = |m: Option<MethodBackup>| m.is_some_and(|m| m.seed);
        ConnectKitHolds::from_copies(
            self.any_enabled(),
            seed(self.password) || seed(self.keychain),
            method_holds_vault(self.password) || method_holds_vault(self.keychain),
        )
    }
}

/// Distill a `RecoveryKitStatus` into the per-method [`BackupOverview`]. Absent
/// status (not loaded yet) → every method `None`. Keychain presence keys off
/// `has_envelope()` (kinds non-empty), never a bare recipient (master F1).
pub(crate) fn backup_overview(status: Option<&RecoveryKitStatus>) -> BackupOverview {
    let Some(s) = status else {
        return BackupOverview {
            password: None,
            keychain: None,
            last_updated: None,
        };
    };
    let password =
        (s.has_encrypted_seed || s.has_encrypted_wallet_descriptor).then_some(MethodBackup {
            seed: s.has_encrypted_seed,
            descriptor: s.has_encrypted_wallet_descriptor,
        });
    let keychain = s
        .owner_self
        .as_ref()
        .filter(|o| o.has_envelope())
        .map(|o| MethodBackup {
            seed: o.envelope_kinds.iter().any(|k| k == "seed"),
            descriptor: o.envelope_kinds.iter().any(|k| k == "descriptor"),
        });
    let owner_updated = s.owner_self.as_ref().and_then(|o| o.updated_at.as_deref());
    let last_updated = later_timestamp(s.updated_at.as_deref(), owner_updated);
    BackupOverview {
        password,
        keychain,
        last_updated,
    }
}

/// User-facing names of the halves a method holds, in a fixed order (seed
/// first). Empty for a method holding nothing, which `backup_overview` never
/// produces — a method with no halves is `None`, not `Some(empty)`.
///
/// The wording matches the rest of this card ("Add Master Seed Phrase", "Your
/// password backup is missing the Wallet Descriptor") rather than the
/// Cube/Vault shorthand used on the Home list, so a user reading the card top
/// to bottom sees one name per artifact.
pub(crate) fn half_labels(m: &MethodBackup) -> Vec<&'static str> {
    let mut out = Vec::with_capacity(2);
    if m.seed {
        out.push("Master Seed Phrase");
    }
    if m.descriptor {
        out.push("Wallet Descriptor");
    }
    out
}

/// What the card should say is *inside* the backup, as opposed to which method
/// protects it. Method pills alone left the most important question unanswered
/// — a kit reading "Password" tells you nothing about whether your Master Seed
/// Phrase, your Wallet Descriptor, or both are actually recoverable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BackupContents {
    /// Nothing backed up by any method — the card is in its Create state and
    /// shows no pills at all.
    Nothing,
    /// Every enabled method holds the same halves, so one row says it for all
    /// of them. The common case, and always true once the card reads "backed
    /// up" on a Cube whose methods are complete for the same shape.
    Shared(Vec<&'static str>),
    /// The enabled methods hold *different* halves — e.g. a password kit with
    /// both halves alongside a phone envelope carrying only the descriptor.
    /// Listed per method, because a shared row would either overstate the
    /// weaker method or understate the stronger one.
    PerMethod(Vec<(&'static str, Vec<&'static str>)>),
}

/// Distill the per-method [`BackupOverview`] into what the card renders under
/// its method pills. Method order is fixed (password first) so the rows don't
/// reshuffle between renders.
pub(crate) fn backup_contents(overview: &BackupOverview) -> BackupContents {
    let mut methods: Vec<(&'static str, &MethodBackup)> = Vec::with_capacity(2);
    if let Some(m) = overview.password.as_ref() {
        methods.push(("Password", m));
    }
    if let Some(m) = overview.keychain.as_ref() {
        methods.push(("Mobile", m));
    }

    match methods.as_slice() {
        [] => BackupContents::Nothing,
        [(_, only)] => BackupContents::Shared(half_labels(only)),
        [(_, a), (_, b)] if a == b => BackupContents::Shared(half_labels(a)),
        rest => BackupContents::PerMethod(
            rest.iter()
                .map(|&(label, m)| (label, half_labels(m)))
                .collect(),
        ),
    }
}

/// Whether a method independently holds everything the Cube's shape requires
/// (master §definitions: completeness is per-method):
///   * with a Vault — seed **and** descriptor;
///   * without one — seed alone.
///
/// There is no passkey arm any more. It used to read "descriptor only, the seed
/// is unextractable on-device", and since **I11** that premise is false: a
/// passkey Cube's Kit carries the encrypted master seed, re-derived from a
/// WebAuthn assertion at Kit time. Keeping a passkey arm here would put this
/// card and `cube_backup_completeness` — which this function is supposed to
/// mirror — back into disagreement, with the card claiming "backed up" for a
/// Cube the duress gate would block.
pub(crate) fn method_complete(m: &MethodBackup, has_vault: bool) -> bool {
    if has_vault {
        m.seed && m.descriptor
    } else {
        m.seed
    }
}

/// The later of two RFC 3339 timestamps, compared by parsed instant so
/// mixed-precision strings sort correctly. Falls back to whichever side parses
/// when only one does, and to the first present value when neither parses.
fn later_timestamp(a: Option<&str>, b: Option<&str>) -> Option<String> {
    match (a, b) {
        (Some(a), Some(b)) => {
            let pa = chrono::DateTime::parse_from_rfc3339(a).ok();
            let pb = chrono::DateTime::parse_from_rfc3339(b).ok();
            match (pa, pb) {
                (Some(pa), Some(pb)) => Some(if pa >= pb { a } else { b }.to_string()),
                (Some(_), None) => Some(a.to_string()),
                (None, Some(_)) => Some(b.to_string()),
                // Neither parses — deterministic fall back to the first (password).
                (None, None) => Some(a.to_string()),
            }
        }
        (Some(a), None) => Some(a.to_string()),
        (None, Some(b)) => Some(b.to_string()),
        (None, None) => None,
    }
}

/// Which Recovery-Kit backup methods are actually in place, from the status.
/// Returns `(password_present, keychain_present)` — presence, not completeness,
/// so a partial method still shows its pill. Thin wrapper over
/// [`backup_overview`]; shared by the Settings card and the protection-choice
/// wizard screen.
pub(crate) fn backup_methods_present(status: Option<&RecoveryKitStatus>) -> (bool, bool) {
    let o = backup_overview(status);
    (o.password.is_some(), o.keychain.is_some())
}

/// Format an RFC 3339 timestamp as the API returns it (e.g.
/// `2026-05-08T14:36:50Z`) into a friendlier `8 May 2026, 14:36 UTC`. Falls
/// back to the raw string if it can't be parsed.
fn format_backup_time(raw: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|dt| {
            let utc = dt.with_timezone(&chrono::Utc);
            utc.format(&coincube_ui::locale::date_pattern(
                "%-d %b %Y, %H:%M UTC",
                &utc,
            ))
            .to_string()
        })
        .unwrap_or_else(|_| raw.to_string())
}

/// The computed textual state of the Recovery-Kit card — title, subtitle, and
/// primary CTA — factored out of [`recovery_kit_card`] so the per-method state
/// matrix (plan §PR1) is unit-testable without standing up iced Elements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CardState {
    title: &'static str,
    subtitle: String,
    primary_label: &'static str,
    primary_mode: RecoveryKitMode,
}

/// The "Create" (nothing backed up yet) card state.
///
/// One state for both shapes. The passkey variant used to say the seed "is
/// protected by your passkey and isn't included in the Recovery Kit"; that
/// claim is gone with **I11**, and its removal matters more than the wording
/// change suggests — a passkey user who read it and skipped the Kit was left
/// with recovery that depended entirely on iCloud Keychain being on, which we
/// can neither require nor detect.
fn create_state() -> CardState {
    CardState {
        title: "Back up your Cube Recovery Kit",
        subtitle: "Back up your Master Seed Phrase and Wallet Descriptor to your Connect \
                   account so you can restore your Cube if you lose this device."
            .to_string(),
        primary_label: "Create Recovery Kit",
        primary_mode: RecoveryKitMode::Create,
    }
}

/// A sentence naming the missing half of an incomplete enabled method (`label`
/// is "password" / "phone"), or `None` when the method is complete for the
/// shape. An enabled method holds at least one half, so for the vault shape the
/// gap is whichever half is absent; for the seed-only (vaultless) shape it
/// names that required half.
fn method_gap_sentence(m: &MethodBackup, has_vault: bool, label: &str) -> Option<String> {
    if method_complete(m, has_vault) {
        return None;
    }
    let missing_half = if m.seed {
        // A vault method that already holds the seed is missing the descriptor.
        "Wallet Descriptor"
    } else {
        // No seed present — the seed is what's missing, in either shape.
        "Master Seed Phrase"
    };
    Some(localized_format!(
        "Your {} backup is missing the {}.",
        "A tu copia con {} le falta: {}.",
        localized_copy(label),
        localized_copy(missing_half)
    ))
}

/// The CTA that closes the *password* method's gap, when the password method is
/// enabled and incomplete. `None` when password is absent or already complete —
/// the gap is then on the keychain method, closed by re-sealing via `Rotate`.
fn password_gap_cta(
    password: &Option<MethodBackup>,
    has_vault: bool,
) -> Option<(&'static str, RecoveryKitMode)> {
    let pw = password.as_ref()?;
    if method_complete(pw, has_vault) {
        return None;
    }
    if pw.seed && !pw.descriptor {
        // Seed backed up, descriptor missing → the existing AddDescriptor branch.
        Some(("Add Wallet Descriptor", RecoveryKitMode::AddDescriptor))
    } else {
        // Descriptor present but seed missing (or vaultless seed-shape with no
        // seed) → the existing AddSeed branch.
        Some(("Add Master Seed Phrase", RecoveryKitMode::AddSeed))
    }
}

/// Derive the card's copy + primary CTA from the per-method [`BackupOverview`]
/// and the Cube's shape. The Cube reads "backed up" iff ≥1 method is enabled
/// and every enabled method is complete for the shape (master F6); any
/// enabled-but-incomplete method drops to the "Finish backing up" state,
/// naming each gap (password first) with the CTA pointed at the first gap.
/// `status_present` distinguishes "loaded, no methods" (Create) from "not
/// loaded yet" (pending or unavailable service status).
fn recovery_kit_card_state(
    overview: &BackupOverview,
    has_vault: bool,
    loading: bool,
    status_present: bool,
) -> CardState {
    // The outer view reaches this card only with an authenticated session.
    // Missing status is pending or failed, not proof that no kit exists.
    if !status_present {
        return CardState {
            title: "Cube Recovery Kit",
            subtitle: if loading {
                "Checking your Connect account…".to_string()
            } else {
                "Recovery Kit status is unavailable. Refresh before making changes.".to_string()
            },
            primary_label: "Create Recovery Kit",
            primary_mode: RecoveryKitMode::Create,
        };
    }

    // No method enabled → Create.
    if !overview.any_enabled() {
        return create_state();
    }

    // Per-method completeness. A disabled method vacuously satisfies the
    // conjunction, so `unwrap_or(true)`.
    let pw_complete = overview
        .password
        .as_ref()
        .map(|m| method_complete(m, has_vault))
        .unwrap_or(true);
    let kc_complete = overview
        .keychain
        .as_ref()
        .map(|m| method_complete(m, has_vault))
        .unwrap_or(true);

    if pw_complete && kc_complete {
        // Every enabled method complete → backed up.
        let title = "Recovery Kit backed up";
        let subtitle = localized_format!(
            "Last updated {}.",
            "Última actualización de {}.",
            overview
                .last_updated
                .as_deref()
                .map(format_backup_time)
                .unwrap_or_else(|| "—".to_string())
        );
        return CardState {
            title,
            subtitle,
            primary_label: "Update",
            primary_mode: RecoveryKitMode::Rotate,
        };
    }

    // At least one enabled method is incomplete → "Finish backing up", listing
    // each gap in deterministic order (password first).
    let mut gaps: Vec<String> = Vec::new();
    if let Some(pw) = &overview.password {
        if let Some(s) = method_gap_sentence(pw, has_vault, "password") {
            gaps.push(s);
        }
    }
    if let Some(kc) = &overview.keychain {
        if let Some(s) = method_gap_sentence(kc, has_vault, "phone") {
            gaps.push(s);
        }
    }

    // The CTA closes the first gap (password first); a keychain-only gap
    // re-seals via Rotate (the protection-choice → phone re-seal fills whatever
    // the tier requires in one pass).
    let (primary_label, primary_mode) = password_gap_cta(&overview.password, has_vault)
        .unwrap_or(("Finish backing up", RecoveryKitMode::Rotate));

    CardState {
        title: "Finish backing up your Recovery Kit",
        subtitle: gaps.join(" "),
        primary_label,
        primary_mode,
    }
}

/// Cube Recovery Kit card — rendered below the local paper-phrase
/// backup card. Shows copy + a primary action that drives the
/// `RecoveryKitMessage` flow. States mirror the plan §6.3 matrix.
///
/// - `has_vault`: gates the "complete" copy — a seed-only kit on a
///   vaultless cube is already "complete" from the user's perspective, so
///   the CTA becomes "Update" rather than "Add Wallet Descriptor".
///
/// The Cube's passkey shape is no longer an input. It used to select a reduced
/// descriptor-only variant, and to **suppress the card entirely** on a passkey
/// Cube with no Vault ("nothing to back up — create a Vault to enable
/// Recovery-Kit backup"). That suppression was the worst of it: the Cube most
/// in need of a Kit was the one shown no way to make one. Since **I11** a
/// passkey Cube backs up its master seed like any other, Vault or no Vault.
#[allow(clippy::too_many_arguments)]
fn recovery_kit_card<'a>(
    has_vault: bool,
    status: Option<&RecoveryKitStatus>,
    loading: bool,
    stale: bool,
    drift: DescriptorDrift,
    imported_state_unknown: bool,
    badge: KitBadge,
    connect: ConnectCopyControl,
    chain: ChainId,
    mut row: page::PageRow<'a, Message>,
) -> (Element<'a, Message>, bool) {
    // One source of truth for what's backed up, by which method (master
    // §definitions). Drives the method lines, the action and Remove.
    let overview = backup_overview(status);
    let state = recovery_kit_card_state(&overview, has_vault, loading, status.is_some());
    let has_kit = overview.any_enabled();

    // The badge says what the kits hold. A status under it says only how
    // far Connect's answer can be trusted.
    if let Some((kind, word)) = kit_status_word(loading, status, stale) {
        row = row.line(page::status(kind, localized_copy(word)));
    }

    // Drift overrides the "complete" state: the action becomes "Update now"
    // and the detail names the stale method(s) (per-method drift, PR 3).
    let reseal = kit_needs_reseal(status, loading, stale);
    let (detail, primary_label, primary_mode) = kit_detail_action(
        loading,
        stale,
        status,
        &drift,
        imported_state_unknown,
        has_kit,
        reseal,
        state,
    );

    if let Some(detail) = detail {
        row = row.line(page::muted(detail));
    }
    row = add_kit_backup_details(row, &overview);
    if drift.any() {
        row = row.line(
            text(localized_copy(drift_warning_line(&drift)))
                .size(12)
                .style(coincube_ui::theme::text::warning),
        );
    }
    if reseal {
        row = row.line(
            text(CopyText::KitOlderProtectionWarning.get())
                .size(12)
                .style(coincube_ui::theme::text::warning),
        );
    }

    // Refused: one muted Off line in the label column, in place of the
    // Connect copy button.
    if let ConnectCopyControl::Refused { limit } = connect {
        row = row.line(refusal_line(connect_refusal_line(limit, chain)));
    }

    let mut accent = false;
    if status.is_none() || stale {
        row = row
            .control(page::button(
                KIT_PRIMARY_ID,
                localized_copy("Refresh status"),
                (!loading)
                    .then_some(SettingsMessage::RecoveryKit(RecoveryKitMessage::LoadStatus).into()),
            ))
            .control(local_kit_file_button(imported_state_unknown));
    } else {
        let action = badge.settings_action();
        let mode = kit_action_mode(action, &overview, primary_mode);
        let press = (!imported_state_unknown && !loading)
            .then_some(SettingsMessage::RecoveryKit(RecoveryKitMessage::Start(mode)).into());
        // The badge decides the one accent action: Create with no kit,
        // Update when a Vault is not covered. Any other state keeps its
        // plain button.
        accent = action.is_some();
        row = row.control(match action {
            Some(action) => page::primary(KIT_PRIMARY_ID, action.label(), press),
            None => {
                let label = match primary_mode {
                    RecoveryKitMode::Create => "Set up Recovery Kit…",
                    _ => primary_label,
                };
                page::button(KIT_PRIMARY_ID, localized_copy(label), press)
            }
        });
        // The Connect copy sits after the kit file action and before
        // Remove…. It is never the accent button.
        match connect {
            ConnectCopyControl::Offer => {
                let press = (!imported_state_unknown && !loading).then_some(
                    SettingsMessage::RecoveryKit(RecoveryKitMessage::StartConnectCopy(mode)).into(),
                );
                row = row.control(page::button(
                    KIT_CONNECT_ID,
                    CopyText::KitConnectCopyAction.get(),
                    press,
                ));
            }
            ConnectCopyControl::Checking => {
                row = row.control(
                    ActionButton::new(
                        KIT_CONNECT_ID,
                        CopyText::KitConnectChecking.get(),
                        ActionKind::Secondary,
                        Message::FocusAction,
                    )
                    .compact()
                    .icon(coincube_ui::icon::dot_icon()),
                );
            }
            ConnectCopyControl::Hidden | ConnectCopyControl::Refused { .. } => {}
        }
    }
    if has_kit && !stale && !loading {
        row = row.control(page::button(
            KIT_REMOVE_ID,
            localized_copy("Remove…"),
            Some(SettingsMessage::RecoveryKit(RecoveryKitMessage::Remove).into()),
        ));
    }
    (row.top().into(), accent)
}

/// The flow the Recovery Kit action starts: the one this state already
/// started, with one exception. Create on a Cube whose only copy is a phone
/// copy with no seed starts a new kit, because that state's own flow
/// re-seals the phone copy at its tier, which may add no seed. A password
/// kit with no seed already starts Add seed.
fn kit_action_mode(
    action: Option<KitAction>,
    overview: &BackupOverview,
    state_mode: RecoveryKitMode,
) -> RecoveryKitMode {
    match action {
        Some(KitAction::Create) if overview.password.is_none() => RecoveryKitMode::Create,
        _ => state_mode,
    }
}

fn amounts_and_currency<'a>(
    new_unit_setting: &'a UnitSetting,
    display_mode: DisplayMode,
    display_mode_allowed: bool,
    new_price_setting: &'a PriceSetting,
    currencies_list: &'a [Currency],
    btcb2: bool,
    show_direction_badges: bool,
) -> Element<'a, Message> {
    Column::new()
        .spacing(0)
        .width(Length::Fill)
        .push(bitcoin_display_unit(new_unit_setting))
        .push(display_mode_choice(display_mode, display_mode_allowed))
        .push(fiat_price(new_price_setting, currencies_list, btcb2))
        .push(direction_badges_toggle(show_direction_badges))
        .into()
}

fn direction_badges_toggle<'a>(show: bool) -> Element<'a, Message> {
    setting_row(
        localized_copy("Direction badges"),
        toggle("settings-direction-badges", show, Message::FocusAction)
            .on_toggle(|value| SettingsMessage::ToggleDirectionBadges(value).into()),
    )
    .tag(localized_copy("This device"))
    .description(localized_copy("In and Out badges in Activity."))
    .into()
}

/// The Settings artboard places a select's label in the left column. The
/// reusable select draws its own clickable label above the field, so keep the
/// same focus behavior here while retaining the two-column setting row.
fn labeled_select_row<'a>(
    label: &'static str,
    description: Option<&'static str>,
    select_id: &'static str,
    enabled: bool,
    control: Element<'a, Message>,
) -> Element<'a, Message> {
    let label_text = coincube_ui::component::design::label(label);
    let label: Element<'a, Message> = if enabled {
        mouse_area(label_text)
            .on_press(Message::FocusAction(iced::advanced::widget::Id::new(
                select_id,
            )))
            .into()
    } else {
        label_text.into()
    };
    let mut left = Column::new().spacing(2).width(Length::Fill).push(label);
    if let Some(description) = description {
        left = left.push(text(description).size(13).style(theme::text::secondary));
    }
    let body = Row::new()
        .spacing(24)
        .align_y(Alignment::Center)
        .push(left)
        .push(Container::new(control).align_x(iced::alignment::Horizontal::Right));
    Column::new()
        .width(Length::Fill)
        .push(Container::new(body).padding([12, 0]))
        .push(
            Container::new(Space::new())
                .width(Length::Fill)
                .height(Length::Fixed(1.0))
                .style(theme::design::control::divider),
        )
        .into()
}

fn display_mode_choice<'a>(current: DisplayMode, allowed: bool) -> Element<'a, Message> {
    setting_row(
        localized_copy("Primary amount"),
        segmented(
            [
                segment(
                    "settings-primary-bitcoin",
                    DisplayMode::BitcoinNative,
                    "Bitcoin",
                ),
                segment("settings-primary-fiat", DisplayMode::FiatNative, "Fiat"),
            ],
            Some(current),
            Message::FocusAction,
        )
        .size(SegmentSize::Compact)
        .plain()
        .on_select_maybe(allowed.then_some({
            move |selected| {
                if selected == current {
                    Message::FocusAction(iced::advanced::widget::Id::new(match selected {
                        DisplayMode::BitcoinNative => "settings-primary-bitcoin",
                        DisplayMode::FiatNative => "settings-primary-fiat",
                    }))
                } else {
                    Message::FlipDisplayMode
                }
            }
        })),
    )
    .description(localized_copy("Shown large."))
    .into()
}

pub fn bitcoin_display_unit<'a>(new_unit_setting: &'a UnitSetting) -> Element<'a, Message> {
    let current = new_unit_setting.display_unit;
    setting_row(
        localized_copy("Bitcoin unit"),
        segmented(
            [
                segment("settings-unit-btc", BitcoinDisplayUnit::BTC, "BTC"),
                segment("settings-unit-sats", BitcoinDisplayUnit::Sats, "Sats"),
            ],
            Some(current),
            Message::FocusAction,
        )
        .size(SegmentSize::Compact)
        .plain()
        .on_select(move |selected| {
            if selected == current {
                Message::FocusAction(iced::advanced::widget::Id::new(match selected {
                    BitcoinDisplayUnit::BTC => "settings-unit-btc",
                    BitcoinDisplayUnit::Sats => "settings-unit-sats",
                }))
            } else {
                SettingsMessage::DisplayUnitChanged(selected).into()
            }
        }),
    )
    .into()
}

pub fn fiat_price<'a>(
    new_price_setting: &'a PriceSetting,
    currencies_list: &'a [Currency],
    btcb2: bool,
) -> Element<'a, Message> {
    let enabled = new_price_setting.is_enabled;
    let source = if btcb2 {
        crate::services::fiat::PriceSource::Coincube
    } else {
        new_price_setting.source
    };
    let sources = if btcb2 {
        &ALL_PRICE_SOURCES[..1]
    } else {
        &ALL_PRICE_SOURCES[..]
    };
    let mut rows = Column::new()
        .spacing(0)
        .width(Length::Fill)
        .push(setting_row(
            localized_copy("Fiat estimates"),
            toggle("settings-fiat-estimates", enabled, Message::FocusAction)
                .on_toggle(|value| FiatMessage::Enable(value).into()),
        )
        .description(localized_copy("Approximate values beside Bitcoin amounts."))
        .note(
            "Fiat price data is provided by third-party services. Availability and accuracy are not guaranteed.",
            Tone::Muted,
        ))
        .push(labeled_select_row(
            "Currency",
            None,
            "settings-fiat-currency",
            enabled,
            select(
                "settings-fiat-currency",
                "Currency",
                currencies_list.iter().copied().map(|currency| (currency, currency.to_string())),
                Some(new_price_setting.currency),
                Message::FocusAction,
            )
            .hide_label()
            .width(Length::Fixed(232.0))
            .on_select_maybe(enabled.then_some(|currency| FiatMessage::CurrencyEdited(currency).into()))
            .into(),
        ))
        .push(labeled_select_row(
            "Exchange-rate source",
            None,
            "settings-fiat-source",
            enabled,
            select(
                "settings-fiat-source",
                "Exchange-rate source",
                sources.iter().copied().map(|price_source| (price_source, price_source.to_string())),
                Some(source),
                Message::FocusAction,
            )
            .hide_label()
            .width(Length::Fixed(232.0))
            .on_select_maybe(enabled.then_some(|price_source| FiatMessage::SourceEdited(price_source).into()))
            .into(),
        ));
    if let Some(attribution) = source.attribution().filter(|_| enabled) {
        rows = rows.push(
            Row::new()
                .push(Space::new().width(Length::Fill))
                .push(text(attribution).size(12).style(theme::text::secondary)),
        );
    }
    rows.into()
}

/// Per-method descriptor drift verdict (per-method drift, PR 3). Each enabled
/// method's cached descriptor fingerprint is compared to the live descriptor
/// independently, so re-sealing one method clears only that method's warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct DescriptorDrift {
    pub(crate) password: bool,
    pub(crate) keychain: bool,
}

impl DescriptorDrift {
    /// Any enabled method's descriptor is out of sync with the live Vault.
    pub(crate) fn any(&self) -> bool {
        self.password || self.keychain
    }
}

/// Per-method drift verdicts for the Recovery-Kit card. Each method is judged by
/// the same positive-evidence-only rule as [`method_descriptor_drift`]:
/// `{password,keychain}_present` is whether that method has a descriptor on the
/// server; `*_slot` is that method's last locally-cached upload fingerprint;
/// `live` is what the wallet would currently upload.
fn descriptor_drift(
    live: Option<&str>,
    password_present: bool,
    password_slot: Option<&str>,
    keychain_present: bool,
    keychain_slot: Option<&str>,
) -> DescriptorDrift {
    DescriptorDrift {
        password: method_descriptor_drift(password_present, live, password_slot),
        keychain: method_descriptor_drift(keychain_present, live, keychain_slot),
    }
}

/// Whether a single backup method's descriptor is out of sync with the live
/// Vault. Split out of `general_section` so the branch table is testable without
/// standing up a full `Cache`, and shared by both methods (PR 3).
///
/// - `present`: this method reports a descriptor backed up on Connect
///   (password: `has_encrypted_wallet_descriptor`; keychain:
///   `envelope_kinds ∋ "descriptor"`).
/// - `live`: SHA-256 of what the live wallet would currently upload
///   (`None` when no Vault is loaded).
/// - `cached`: SHA-256 of what this device last backed up for this method
///   (`None` when the local slot was cleared, the kit was made from a different
///   install, or the backup predates the slot field).
fn method_descriptor_drift(present: bool, live: Option<&str>, cached: Option<&str>) -> bool {
    if !present {
        return false;
    }
    match (live, cached) {
        // Both present — direct comparison. This is the only branch
        // with positive evidence of drift; everything else is
        // absence-of-evidence and must not fire the banner.
        (Some(live), Some(cached)) => live != cached,
        // Live descriptor known, no cached hash. This happens for:
        // kit restored onto this device (we never re-uploaded so
        // never populated the cache), kit uploaded from a different
        // device, and installs that pre-date the cache field. In
        // all three, the server's descriptor-present flag already
        // tells us a backup exists — firing the banner
        // here produces a *permanent* false positive that stays up
        // until the user manually re-uploads, training them to
        // ignore the signal entirely (banner blindness). The
        // always-visible "Update" CTA on the card is the right
        // affordance for users who want to force a refresh; the
        // banner is reserved for confirmed drift.
        (Some(_), None) => false,
        // No live fingerprint (no Vault loaded yet) → can't compare.
        _ => false,
    }
}

/// The card subtitle when a descriptor has drifted — names the stale method(s)
/// (per-method drift, PR 3). Empty string when nothing drifted (callers guard
/// with [`DescriptorDrift::any`]).
fn drift_subtitle(d: &DescriptorDrift) -> &'static str {
    match (d.password, d.keychain) {
        (true, true) => localized_copy(
            "Your Wallet Descriptor changed since your last backup — update both copies now.",
        ),
        (true, false) => {
            localized_copy("Your password backup's Wallet Descriptor is out of date — update now.")
        }
        (false, true) => {
            localized_copy("Your phone backup's Wallet Descriptor is out of date — update now.")
        }
        (false, false) => "",
    }
}

/// The inline ⚠ warning line under the pills when a descriptor has drifted —
/// names the stale method(s) (per-method drift, PR 3).
fn drift_warning_line(d: &DescriptorDrift) -> &'static str {
    match (d.password, d.keychain) {
        (true, true) => "⚠ Your password and phone descriptors are out of sync with your Vault.",
        (true, false) => "⚠ Your password descriptor is out of sync with your Vault.",
        (false, true) => "⚠ Your phone descriptor is out of sync with your Vault.",
        (false, false) => "",
    }
}

fn notified_keyholders_row<'a>(ra: &RecoveryAlerts) -> page::PageRow<'a, Message> {
    let mut who = Column::new().spacing(2).width(Length::Fill);
    if ra.recipients.notified.is_empty() {
        // Deliberately does *not* say "add keyholders": a Vault's
        // keyholders are its signers, fixed when the descriptor is sealed.
        who = who.push(page::muted(localized_copy(
            "No one would be alerted for this Vault. Alert recipients are this Vault's \
             keyholders and beneficiaries; its keyholders are fixed when the Vault is \
             built, so they can't be added to an existing Vault.",
        )));
    } else {
        for r in &ra.recipients.notified {
            // Tag beneficiaries so a mixed list stays honest under a
            // heading that says "keyholders". Keyholders read plain.
            // The address the alert goes to, with the person's display name
            // after it when they set one.
            let who_line = crate::services::coincube::display_name::one_line(
                r.display_name.as_deref(),
                &r.email,
            );
            let line = match r.role {
                VaultMemberRole::Keyholder => who_line,
                role => format!("{} — {}", who_line, role),
            };
            who = who.push(text(line).size(13));
        }
    }
    // Members who hold a notifiable role but have no address on file.
    if ra.recipients.unreachable > 0 {
        let n = ra.recipients.unreachable;
        let (noun, verb) = if n == 1 {
            ("member", "has")
        } else {
            ("members", "have")
        };
        who = who.push(page::muted(localized_format!(
            "{} {} of this Vault {} no email on file, so COINCUBE can't alert them.", "{} {} de este Vault {} no email en el archivo, por lo que COINCUBE no puede alertarlos.",
            n, noun, verb,
        )));
    }
    page::row(localized_copy("Keyholders who'd be notified"))
        .line(who)
        .top()
}

/// How far Connect's answer can be trusted, when that needs saying: still
/// loading, not loaded, or the last one known. `None` once it is current,
/// when the badge alone speaks.
fn kit_status_word(
    loading: bool,
    status: Option<&RecoveryKitStatus>,
    stale: bool,
) -> Option<(page::Status, &'static str)> {
    if loading {
        Some((page::Status::Busy, "Checking…"))
    } else if status.is_none() {
        Some((page::Status::Unknown, "Status unavailable"))
    } else if stale {
        Some((page::Status::Unknown, "Last known state"))
    } else {
        None
    }
}

/// Whether the card should nudge the owner to re-create a password kit that
/// Connect reports was sealed under the v1 envelope header (CDSK-79 D7). Only
/// on a current answer: a stale or loading status cannot start a change, so it
/// must not ask for one.
fn kit_needs_reseal(status: Option<&RecoveryKitStatus>, loading: bool, stale: bool) -> bool {
    !loading && !stale && status.is_some_and(RecoveryKitStatus::needs_reseal)
}

#[allow(clippy::too_many_arguments)]
fn kit_detail_action(
    loading: bool,
    stale: bool,
    status: Option<&RecoveryKitStatus>,
    drift: &DescriptorDrift,
    imported_state_unknown: bool,
    has_kit: bool,
    reseal: bool,
    state: CardState,
) -> (Option<String>, &'static str, RecoveryKitMode) {
    let CardState {
        subtitle,
        primary_label,
        primary_mode,
        ..
    } = state;
    if loading {
        (None, primary_label, primary_mode)
    } else if stale && status.is_some() {
        (
            Some(localized_copy("Showing the last known Recovery Kit state. Reconnect and refresh before changing it.").to_string()),
            primary_label,
            primary_mode,
        )
    } else if imported_state_unknown {
        (
            Some(localized_copy("Connect and refresh this Bitcoin wallet before checking or updating its Recovery Kit.").to_string()),
            primary_label,
            primary_mode,
        )
    } else if drift.any() {
        (
            Some(drift_subtitle(drift).to_string()),
            "Update now",
            RecoveryKitMode::Rotate,
        )
    } else if status.is_none() || !has_kit {
        (None, primary_label, primary_mode)
    } else if reseal && primary_mode == RecoveryKitMode::Rotate && primary_label == "Update" {
        // A complete kit sealed under the old header. Every mode re-seals
        // every half the Cube holds at the current cost, so a gap's own
        // action (Add seed / Add descriptor) already upgrades it; only the
        // plain "Update" is renamed to say what it is for.
        (
            Some(subtitle),
            CopyText::KitRecreate.get(),
            RecoveryKitMode::Rotate,
        )
    } else {
        (Some(subtitle), primary_label, primary_mode)
    }
}

fn add_kit_backup_details<'a>(
    mut row: page::PageRow<'a, Message>,
    overview: &BackupOverview,
) -> page::PageRow<'a, Message> {
    let (password_present, keychain_present) =
        (overview.password.is_some(), overview.keychain.is_some());
    if password_present || keychain_present {
        let mut methods: Vec<&str> = Vec::new();
        if password_present {
            methods.push("Password");
        }
        if keychain_present {
            methods.push("Mobile");
        }
        row = row.line(page::muted(localized_format!(
            "Protected by: {}",
            "Protegido por: {}",
            methods
                .iter()
                .map(|method| localized_copy(method))
                .collect::<Vec<_>>()
                .join(" · ")
        )));
    }
    // What each copy holds, when the copies differ. When they agree, the
    // line under the badge has already said it.
    if let BackupContents::PerMethod(per_method) = backup_contents(overview) {
        for (method, halves) in per_method {
            row = row.line(page::muted(localized_format!(
                "{} holds: {}",
                "{} contiene: {}",
                localized_copy(method),
                halves
                    .iter()
                    .map(|half| localized_copy(half))
                    .collect::<Vec<_>>()
                    .join(" · ")
            )));
        }
    }
    row
}

#[cfg(test)]
mod tests {
    fn assert_amounts_and_currency(
        inspection: &crate::app::view::shared::landing::capture::Inspection,
        appearance: &str,
        outer: (u32, u32),
        enabled: bool,
    ) {
        use iced::advanced::widget::Id;

        for label in [
            "Bitcoin unit",
            "Primary amount",
            "Fiat estimates",
            "Currency",
            "Exchange-rate source",
            "Direction badges",
            "This device",
        ] {
            assert!(
                inspection.contains(label),
                "{} {:?}: {}",
                appearance,
                outer,
                label,
            );
        }
        for id in [
            "settings-unit-btc",
            "settings-primary-bitcoin",
            "settings-fiat-estimates",
            "settings-direction-badges",
        ] {
            assert!(
                inspection.has_focus(Id::new(id)),
                "{} {:?}: {}",
                appearance,
                outer,
                id,
            );
        }
        for id in ["settings-fiat-currency", "settings-fiat-source"] {
            assert_eq!(
                inspection.has_focus(Id::new(id)),
                enabled,
                "{} {:?}: {} enablement",
                appearance,
                outer,
                id,
            );
        }
    }

    #[test]
    fn cube_name_status_puts_unsaved_edits_before_sync_progress() {
        use super::{cube_name_status, page::Status};
        use crate::app::cache::CubeNameSync;
        assert_eq!(cube_name_status("Home", CubeNameSync::Idle, None), None);
        // Typing the saved name back, or only spaces, is not an edit.
        assert_eq!(
            cube_name_status("Home", CubeNameSync::Idle, Some(" Home ")),
            None
        );
        assert_eq!(
            cube_name_status("Home", CubeNameSync::Idle, Some("  ")),
            None
        );
        assert_eq!(
            cube_name_status("Home", CubeNameSync::Synced, Some("Holiday")).map(|(s, _)| s),
            Some(Status::Warn)
        );
        assert_eq!(
            cube_name_status("Home", CubeNameSync::Syncing, None).map(|(s, _)| s),
            Some(Status::Busy)
        );
        assert_eq!(
            cube_name_status("Home", CubeNameSync::Synced, None).map(|(s, _)| s),
            Some(Status::Ok)
        );
        assert_eq!(
            cube_name_status("Home", CubeNameSync::SyncFailed, None).map(|(s, _)| s),
            Some(Status::Warn)
        );
        // The field still holds the submitted name while it saves, and
        // after a failed save: those states win over "Not saved yet".
        assert_eq!(
            cube_name_status("Home", CubeNameSync::Saving, Some("Holiday")).map(|(s, _)| s),
            Some(Status::Busy)
        );
        assert_eq!(
            cube_name_status("Home", CubeNameSync::SaveFailed, Some("Holiday")).map(|(s, _)| s),
            Some(Status::Bad)
        );
    }

    #[test]
    fn backup_page_is_spanish() {
        use crate::app::state::preferences::BalancePrivacy;
        use crate::app::view::{nav::shell::capture_tests, shared::landing::capture};
        use coincube_ui::locale::{render_in, Language};
        for (open, has_vault) in [(false, false), (true, false), (true, true)] {
            let mut cache = capture_tests::cache(false, BalancePrivacy::Shown);
            cache.has_vault = has_vault;
            cache.has_imported_bitcoin = false;
            let view = render_in(Language::Spanish, || {
                recovery_overview(&cache, open, None, None)
            });
            let inspection = capture::inspect(
                "backup-es",
                view,
                (1440, 900),
                "dark",
                coincube_ui::theme::Theme::dark(),
            );
            inspection.assert_spanish("Settings › Cube › Backup & protection");
            assert!(inspection.contains("Avanzado"));
            if open {
                for copy in [
                    "Otras formas de respaldar este Cube.",
                    "Frase de recuperación",
                    "12 palabras",
                    "Descriptor del Vault",
                    "El mapa público de tu Vault",
                ] {
                    assert!(inspection.contains(copy), "missing {:?}", copy);
                }
                assert_eq!(inspection.contains("Aún no hay Vault"), !has_vault);
            }
        }
    }

    /// Advanced is closed until asked for. Open, it holds the intro and the
    /// two rows; the Vault descriptor row offers Show… only with a Vault.
    /// No other backup path appears, and neither row has the accent.
    #[test]
    fn advanced_holds_the_recovery_phrase_and_the_vault_descriptor() {
        use crate::app::state::preferences::BalancePrivacy;
        use crate::app::view::{nav::shell::capture_tests, shared::landing::capture};
        for (appearance, palette) in capture_tests::themes() {
            for has_vault in [false, true] {
                let mut cache = capture_tests::cache(appearance == "light", BalancePrivacy::Shown);
                cache.has_vault = has_vault;
                cache.has_imported_bitcoin = false;
                let closed = capture::inspect(
                    "advanced-closed",
                    recovery_overview(&cache, false, None, None),
                    (1024, 768),
                    appearance,
                    palette,
                );
                assert!(closed.contains("Advanced"));
                for copy in ["Other ways to back up this Cube.", "Recovery phrase"] {
                    assert!(!closed.contains(copy), "closed Advanced shows {:?}", copy);
                }
                let open = capture::inspect(
                    "advanced-open",
                    recovery_overview(&cache, true, None, None),
                    (1024, 768),
                    appearance,
                    palette,
                );
                for copy in [
                    "Advanced",
                    "Other ways to back up this Cube.",
                    "Recovery phrase",
                    "12 words",
                    "Vault descriptor",
                    "Your Vault's public map",
                ] {
                    assert!(open.contains(copy), "missing {:?}", copy);
                }
                let shows = open.text.iter().filter(|(v, _)| v == "Show…").count();
                assert_eq!(shows, if has_vault { 2 } else { 1 });
                assert_eq!(open.contains("No Vault yet"), !has_vault);
                for gone in [
                    "Seed phrase",
                    "Confirm seed phrase",
                    "Reveal seed phrase…",
                    "Local backup",
                    "Vault backup file",
                ] {
                    assert!(!open.contains(gone), "unexpected {:?}", gone);
                }
                assert!(
                    open.text
                        .iter()
                        .all(|(_, bounds)| bounds.y + bounds.height <= 768.0),
                    "Advanced must fit at 1024×768"
                );
            }
        }
    }

    use super::*;

    #[derive(Default)]
    struct LabelBounds(Vec<(String, iced::Rectangle)>);

    impl iced::advanced::widget::Operation for LabelBounds {
        fn traverse(
            &mut self,
            operate: &mut dyn FnMut(&mut dyn iced::advanced::widget::Operation),
        ) {
            operate(self);
        }

        fn text(
            &mut self,
            _: Option<&iced::advanced::widget::Id>,
            bounds: iced::Rectangle,
            value: &str,
        ) {
            self.0.push((value.to_owned(), bounds));
        }
    }

    #[test]
    fn currency_and_source_labels_focus_only_enabled_selects() {
        use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
        use iced::{mouse, Size};

        for font in coincube_ui::font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(font);
        }
        let currencies = [Currency::USD, Currency::EUR];
        for enabled in [true, false] {
            let price = PriceSetting {
                is_enabled: enabled,
                ..PriceSetting::default()
            };
            for (label, target) in [
                ("Currency", "settings-fiat-currency"),
                ("Exchange-rate source", "settings-fiat-source"),
            ] {
                let renderer =
                    iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
                        coincube_ui::font::REGULAR,
                        iced::Pixels(16.0),
                        Some("tiny-skia"),
                    ))
                    .unwrap();
                let mut element = fiat_price(&price, &currencies, false);
                let mut tree = Tree::new(element.as_widget());
                let size = Size::new(652.0, 400.0);
                let node = element.as_widget_mut().layout(
                    &mut tree,
                    &renderer,
                    &layout::Limits::new(Size::ZERO, size),
                );
                let mut labels = LabelBounds::default();
                element.as_widget_mut().operate(
                    &mut tree,
                    Layout::new(&node),
                    &renderer,
                    &mut labels,
                );
                let bounds = labels
                    .0
                    .iter()
                    .find_map(|(text, bounds)| (text == label).then_some(*bounds))
                    .expect("visible select label");
                let mut messages = Vec::new();
                for event in [
                    iced::Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                    iced::Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
                ] {
                    element.as_widget_mut().update(
                        &mut tree,
                        &event,
                        Layout::new(&node),
                        mouse::Cursor::Available(bounds.center()),
                        &renderer,
                        &mut iced::advanced::clipboard::Null,
                        &mut iced::advanced::Shell::new(&mut messages),
                        &iced::Rectangle::with_size(size),
                    );
                }
                assert_eq!(
                    messages.len(),
                    usize::from(enabled),
                    "{} enabled={}",
                    label,
                    enabled,
                );
                if enabled {
                    assert!(matches!(
                        messages.as_slice(),
                        [Message::FocusAction(id)] if id == &iced::advanced::widget::Id::new(target)
                    ));
                }
            }
        }
    }

    /// Settings → General under the pinned head it takes from its route, at
    /// the top and scrolled (Tenshu v175 L3). Opt-in:
    /// `TOP_BAR_CAPTURE_DIR=<dir> cargo test -p coincube-gui --lib
    /// page_head_capture -- --ignored`.
    #[test]
    #[ignore = "writes PNG frames; needs a GPU adapter"]
    fn page_head_capture_settings() {
        use crate::app::state::preferences::BalancePrivacy;
        use crate::app::view::nav::shell::capture_tests;
        let Some(directory) = capture_tests::directory() else {
            return;
        };
        let mut renderer = capture_tests::renderer();
        let menu = Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::General));
        let price = PriceSetting::default();
        let unit = UnitSetting::default();
        let currencies = [Currency::USD, Currency::EUR];
        for (appearance, palette) in capture_tests::themes() {
            let cache = capture_tests::cache(appearance == "light", BalancePrivacy::Shown);
            capture_tests::save_page_head_frames(
                &mut renderer,
                &directory,
                "settings",
                appearance,
                &palette,
                || general_section(&menu, &cache, &price, &unit, &currencies, true, false, None),
            );
        }
    }

    #[test]
    fn amounts_and_currency_fits_both_themes_and_window_sizes() {
        use crate::app::view::shared::landing::capture;

        let unit = UnitSetting::default();
        let currencies = [Currency::USD, Currency::EUR];
        for (appearance, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            for outer in [(1024, 768), (1440, 900)] {
                for enabled in [true, false] {
                    let price = PriceSetting {
                        is_enabled: enabled,
                        ..PriceSetting::default()
                    };
                    let content: Element<'_, Message> = Column::new()
                        .spacing(20)
                        .push(coincube_ui::component::design::section(
                            "Amounts & currency",
                        ))
                        .push(amounts_and_currency(
                            &unit,
                            DisplayMode::BitcoinNative,
                            true,
                            &price,
                            &currencies,
                            false,
                            true,
                        ))
                        .into();
                    let inspection = capture::inspect(
                        if enabled {
                            "r26-settings-amounts"
                        } else {
                            "r26-settings-amounts-fiat-off"
                        },
                        content,
                        outer,
                        appearance,
                        theme,
                    );
                    assert_amounts_and_currency(&inspection, appearance, outer, enabled);
                }
            }
        }
    }

    #[test]
    fn unregistered_cube_uses_session_restore_without_wrong_account_handoff() {
        let restored_session = cache::Cache {
            restorable_connect_session: true,
            ..cache::Cache::default()
        };
        let (label, route) = unregistered_cube_action(&restored_session).unwrap();
        assert_eq!(label, "Restore Connect session");
        assert!(matches!(
            route,
            Message::ConnectAccount(ConnectAccountMessage::Init)
        ));

        let authenticated = cache::Cache {
            connect_authenticated: true,
            restorable_connect_session: true,
            ..cache::Cache::default()
        };
        let (label, route) = unregistered_cube_action(&authenticated).unwrap();
        assert_eq!(label, "Retry Cube connection");
        assert!(matches!(
            route,
            Message::ConnectCube(ConnectCubeMessage::RetryRegistration)
        ));

        // A registered Cube has no registration CTA, and a missing session
        // uses the separate sign-in prompt above this card.
        let registered = cache::Cache {
            current_cube_server_id: Some(7),
            ..restored_session.clone()
        };
        assert!(unregistered_cube_action(&registered).is_none());
        assert!(unregistered_cube_action(&cache::Cache::default()).is_none());
    }

    #[test]
    fn cube_data_exports_reuses_only_available_destinations() {
        assert!(matches!(
            recovery_kit_route(),
            Menu::Cube(CubeSubMenu::Settings(CubeSettingsOption::Recovery))
        ));
        let regular = cache::Cache {
            has_vault: true,
            ..cache::Cache::default()
        };
        assert!(matches!(
            vault_data_route(&regular),
            Some(Menu::Vault(VaultSubMenu::Settings(Some(
                SettingsOption::ImportExport
            ))))
        ));
        let no_vault = cache::Cache::default();
        assert!(vault_data_route(&no_vault).is_none());
        // An imported Vault's exports live in its Vault Settings too.
        let imported = cache::Cache {
            has_vault: false,
            has_imported_bitcoin: true,
            ..cache::Cache::default()
        };
        assert!(matches!(
            vault_data_route(&imported),
            Some(Menu::Vault(VaultSubMenu::Settings(Some(
                SettingsOption::ImportExport
            ))))
        ));
    }

    #[test]
    fn no_drift_when_server_has_no_descriptor() {
        // Card's "incomplete" copy already covers this case; drift
        // must not double up the signal.
        assert!(!method_descriptor_drift(false, Some("a"), Some("b")));
        assert!(!method_descriptor_drift(false, Some("a"), None));
        assert!(!method_descriptor_drift(false, None, Some("b")));
    }

    #[test]
    fn drift_when_live_and_cached_differ() {
        assert!(method_descriptor_drift(true, Some("a"), Some("b")));
    }

    #[test]
    fn no_drift_when_live_and_cached_match() {
        assert!(!method_descriptor_drift(true, Some("a"), Some("a")));
    }

    #[test]
    fn no_drift_when_cached_missing_but_live_present() {
        // The drift banner must fire only on *positive evidence* of
        // drift (cached hash known + different). Absence of a local
        // cached fingerprint is the normal state after a kit is
        // restored to this device, uploaded from another device, or
        // created by a client version predating the cache field.
        // The server's descriptor-present flag is the
        // authoritative signal that a backup exists; firing a
        // permanent banner here would train users to tune it out.
        assert!(!method_descriptor_drift(true, Some("a"), None));
    }

    #[test]
    fn no_drift_when_live_missing() {
        // No Vault loaded yet — can't compute a comparison.
        // `present` being true here means another
        // device backed up the descriptor; we can't usefully flag
        // drift until this device has a wallet to diff against.
        assert!(!method_descriptor_drift(true, None, Some("b")));
        assert!(!method_descriptor_drift(true, None, None));
    }

    // ── Per-method descriptor drift (plan §PR3) ─────────────────────────────
    //
    // Each enabled method is judged independently against the live descriptor,
    // so re-sealing one method clears only that method's warning. The
    // positive-evidence-only rule carries over per slot (a missing slot never
    // fires that method's banner).

    #[test]
    fn drift_only_flags_the_stale_method() {
        // Password fresh (slot matches live), keychain stale (slot differs).
        let d = descriptor_drift(Some("live"), true, Some("live"), true, Some("old"));
        assert_eq!(
            d,
            DescriptorDrift {
                password: false,
                keychain: true
            }
        );
        assert!(d.any());
        // The inverse: password stale, keychain fresh.
        let d = descriptor_drift(Some("live"), true, Some("old"), true, Some("live"));
        assert_eq!(
            d,
            DescriptorDrift {
                password: true,
                keychain: false
            }
        );
    }

    #[test]
    fn drift_flags_both_methods_when_both_stale() {
        let d = descriptor_drift(Some("live"), true, Some("old"), true, Some("older"));
        assert_eq!(
            d,
            DescriptorDrift {
                password: true,
                keychain: true
            }
        );
    }

    #[test]
    fn no_drift_when_both_methods_match_live() {
        let d = descriptor_drift(Some("live"), true, Some("live"), true, Some("live"));
        assert!(!d.any());
    }

    #[test]
    fn drift_ignores_a_disabled_method() {
        // Keychain not present on the server → its slot is irrelevant even if it
        // differs from live; only the enabled password method is judged.
        let d = descriptor_drift(Some("live"), true, Some("old"), false, Some("whatever"));
        assert_eq!(
            d,
            DescriptorDrift {
                password: true,
                keychain: false
            }
        );
    }

    #[test]
    fn restored_install_with_no_slots_never_drifts() {
        // Both methods present on the server, but neither local slot exists
        // (fresh restore / other-device upload / pre-field install) →
        // positive-evidence-only means no banner for either method.
        let d = descriptor_drift(Some("live"), true, None, true, None);
        assert!(!d.any());
    }

    #[test]
    fn no_drift_before_a_vault_loads() {
        // No live fingerprint yet → nothing to compare, either method.
        let d = descriptor_drift(None, true, Some("old"), true, Some("older"));
        assert!(!d.any());
    }

    #[test]
    fn drift_copy_names_the_stale_methods() {
        let phone_only = DescriptorDrift {
            password: false,
            keychain: true,
        };
        assert!(drift_subtitle(&phone_only).contains("phone"));
        assert!(drift_warning_line(&phone_only).contains("phone"));

        let password_only = DescriptorDrift {
            password: true,
            keychain: false,
        };
        assert!(drift_subtitle(&password_only).contains("password"));
        assert!(drift_warning_line(&password_only).contains("password"));

        let both = DescriptorDrift {
            password: true,
            keychain: true,
        };
        assert!(drift_subtitle(&both).contains("both"));
        assert!(
            drift_warning_line(&both).contains("password")
                && drift_warning_line(&both).contains("phone")
        );

        // No drift → empty (callers guard with `any()`).
        let none = DescriptorDrift::default();
        assert!(drift_subtitle(&none).is_empty());
        assert!(drift_warning_line(&none).is_empty());
    }

    // ── Per-method backup overview + card state matrix (plan §PR1) ──────────
    //
    // These pin the single source of truth (`backup_overview`/`method_complete`)
    // and the card copy derived from it. The bug they guard: the old card read
    // only the password-kit halves, so a keychain-only backup showed "Create
    // Recovery Kit" with a contradictory Keychain pill and no timestamp.

    use crate::services::coincube::OwnerSelfRecoverySummary;

    /// Password-kit status with the given halves; `owner` folds in the keychain
    /// (phone) summary. `has_recovery_kit` mirrors the password halves (the
    /// server's password-scoped flag) so these fixtures match real payloads.
    fn status(
        seed: bool,
        descriptor: bool,
        updated_at: Option<&str>,
        owner: Option<OwnerSelfRecoverySummary>,
    ) -> RecoveryKitStatus {
        RecoveryKitStatus {
            min_envelope_version: None,
            has_recovery_kit: seed || descriptor,
            has_encrypted_seed: seed,
            has_encrypted_wallet_descriptor: descriptor,
            encryption_scheme: "aes-256-gcm".into(),
            created_at: None,
            updated_at: updated_at.map(|s| s.to_string()),
            owner_self: owner,
        }
    }

    fn owner(kinds: &[&str], updated_at: Option<&str>) -> OwnerSelfRecoverySummary {
        OwnerSelfRecoverySummary {
            has_recipient: true,
            tier: "full_cube".into(),
            envelope_kinds: kinds.iter().map(|k| k.to_string()).collect(),
            updated_at: updated_at.map(|s| s.to_string()),
        }
    }

    /// Convenience: card state for a mnemonic-with-vault cube.
    fn mnemonic_vault_state(st: &RecoveryKitStatus) -> CardState {
        recovery_kit_card_state(&backup_overview(Some(st)), true, false, true)
    }

    // ---- v1 envelope header: nudge to re-create (CDSK-79 D7) ----

    fn with_version(mut st: RecoveryKitStatus, v: Option<u8>) -> RecoveryKitStatus {
        st.min_envelope_version = v;
        st
    }

    /// The label and mode the card's action gets for `st` on a Vault Cube.
    fn reseal_action(
        st: &RecoveryKitStatus,
        loading: bool,
        stale: bool,
        drift: DescriptorDrift,
    ) -> (bool, &'static str, RecoveryKitMode) {
        let reseal = kit_needs_reseal(Some(st), loading, stale);
        let (_, label, mode) = kit_detail_action(
            loading,
            stale,
            Some(st),
            &drift,
            false,
            true,
            reseal,
            mnemonic_vault_state(st),
        );
        (reseal, label, mode)
    }

    #[test]
    fn a_complete_v1_kit_offers_to_recreate_it() {
        let st = with_version(
            status(true, true, Some("2026-01-01T00:00:00Z"), None),
            Some(1),
        );
        let (reseal, label, mode) = reseal_action(&st, false, false, DescriptorDrift::default());
        assert!(reseal);
        assert_eq!(label, "Re-create kit");
        assert_eq!(mode, RecoveryKitMode::Rotate);
    }

    #[test]
    fn a_v2_kit_or_an_unknown_version_keeps_the_plain_update() {
        for v in [Some(2), Some(3), None] {
            let st = with_version(status(true, true, None, None), v);
            let (reseal, label, mode) =
                reseal_action(&st, false, false, DescriptorDrift::default());
            assert!(!reseal, "{:?}", v);
            assert_eq!(label, "Update", "{:?}", v);
            assert_eq!(mode, RecoveryKitMode::Rotate, "{:?}", v);
        }
    }

    #[test]
    fn a_stale_or_loading_status_does_not_nudge() {
        let st = with_version(status(true, true, None, None), Some(1));
        assert!(!kit_needs_reseal(Some(&st), true, false));
        assert!(!kit_needs_reseal(Some(&st), false, true));
        assert!(!kit_needs_reseal(None, false, false));
    }

    #[test]
    fn a_v1_kit_with_a_gap_keeps_the_gap_action() {
        // Seed only on a Vault Cube. "Add Wallet Descriptor" re-seals the seed
        // as well (every mode re-encrypts every half), so it already upgrades
        // the kit; the warning line is shown, the action is not renamed.
        let st = with_version(status(true, false, None, None), Some(1));
        let (reseal, label, mode) = reseal_action(&st, false, false, DescriptorDrift::default());
        assert!(reseal);
        assert_eq!(label, "Add Wallet Descriptor");
        assert_eq!(mode, RecoveryKitMode::AddDescriptor);
    }

    #[test]
    fn a_complete_v1_password_kit_with_a_phone_gap_keeps_finish_backing_up() {
        let st = with_version(
            status(true, true, None, Some(owner(&["seed"], None))),
            Some(1),
        );
        let (reseal, label, mode) = reseal_action(&st, false, false, DescriptorDrift::default());
        assert!(reseal);
        assert_eq!(label, "Finish backing up");
        assert_eq!(mode, RecoveryKitMode::Rotate);
    }

    #[test]
    fn drift_outranks_the_recreate_label() {
        let st = with_version(status(true, true, None, None), Some(1));
        let drift = DescriptorDrift {
            password: true,
            keychain: false,
        };
        let (reseal, label, mode) = reseal_action(&st, false, false, drift);
        assert!(reseal);
        assert_eq!(label, "Update now");
        assert_eq!(mode, RecoveryKitMode::Rotate);
    }

    #[test]
    fn recreate_copy_has_spanish() {
        use coincube_ui::locale::{render_in, Language};
        for t in [CopyText::KitRecreate, CopyText::KitOlderProtectionWarning] {
            let en = render_in(Language::English, || t.get());
            let es = render_in(Language::Spanish, || t.get());
            assert_ne!(en, es);
        }
    }

    // ---- what's *in* the backup, not just which method protects it ----

    #[test]
    fn contents_name_the_halves_a_vaultless_kit_holds() {
        // The reported gap: a Vault-less Cube's card showed a lone "Password"
        // pill, which says how the kit is protected and nothing about whether
        // the Master Seed Phrase is actually in it.
        let st = status(true, false, Some("2026-08-08T17:35:00Z"), None);
        assert_eq!(
            backup_contents(&backup_overview(Some(&st))),
            BackupContents::Shared(vec!["Master Seed Phrase"])
        );
    }

    #[test]
    fn contents_name_both_halves_when_a_vault_is_backed_up() {
        let st = status(true, true, None, None);
        assert_eq!(
            backup_contents(&backup_overview(Some(&st))),
            BackupContents::Shared(vec!["Master Seed Phrase", "Wallet Descriptor"])
        );
    }

    #[test]
    fn contents_are_shared_when_both_methods_hold_the_same_halves() {
        // Two methods, identical contents — one row states it for both rather
        // than repeating the same pills under each method.
        let st = status(true, true, None, Some(owner(&["seed", "descriptor"], None)));
        assert_eq!(
            backup_contents(&backup_overview(Some(&st))),
            BackupContents::Shared(vec!["Master Seed Phrase", "Wallet Descriptor"])
        );
    }

    #[test]
    fn contents_split_per_method_when_the_methods_differ() {
        // A password kit with both halves next to a descriptor-only phone
        // envelope. A shared row would claim the phone can restore a seed it
        // doesn't hold, so each method states its own contents.
        let st = status(true, true, None, Some(owner(&["descriptor"], None)));
        assert_eq!(
            backup_contents(&backup_overview(Some(&st))),
            BackupContents::PerMethod(vec![
                ("Password", vec!["Master Seed Phrase", "Wallet Descriptor"]),
                ("Mobile", vec!["Wallet Descriptor"]),
            ])
        );
    }

    #[test]
    fn contents_are_nothing_when_no_method_holds_anything() {
        // Never-backed-up (the Create state) and a bare recipient with no
        // envelopes uploaded both render no contents row at all.
        assert_eq!(
            backup_contents(&backup_overview(None)),
            BackupContents::Nothing
        );
        let bare = RecoveryKitStatus {
            min_envelope_version: None,
            owner_self: Some(OwnerSelfRecoverySummary {
                has_recipient: true,
                tier: "full_cube".into(),
                envelope_kinds: Vec::new(),
                updated_at: None,
            }),
            ..status(false, false, None, None)
        };
        assert_eq!(
            backup_contents(&backup_overview(Some(&bare))),
            BackupContents::Nothing
        );
    }

    #[test]
    fn half_labels_are_ordered_seed_first() {
        // Fixed order so the pills don't reshuffle between renders.
        assert_eq!(
            half_labels(&MethodBackup {
                seed: true,
                descriptor: true
            }),
            vec!["Master Seed Phrase", "Wallet Descriptor"]
        );
        assert_eq!(
            half_labels(&MethodBackup {
                seed: false,
                descriptor: true
            }),
            vec!["Wallet Descriptor"]
        );
    }

    // ---- method_complete truth table (all shapes) ----

    #[test]
    fn method_complete_vaultless_needs_seed_only() {
        let seed_only = MethodBackup {
            seed: true,
            descriptor: false,
        };
        let desc_only = MethodBackup {
            seed: false,
            descriptor: true,
        };
        assert!(method_complete(&seed_only, false));
        assert!(!method_complete(&desc_only, false));
    }

    #[test]
    fn method_complete_vault_needs_both() {
        let both = MethodBackup {
            seed: true,
            descriptor: true,
        };
        let seed_only = MethodBackup {
            seed: true,
            descriptor: false,
        };
        let desc_only = MethodBackup {
            seed: false,
            descriptor: true,
        };
        assert!(method_complete(&both, true));
        assert!(!method_complete(&seed_only, true));
        assert!(!method_complete(&desc_only, true));
    }

    /// **I11**, from the card's side. A descriptor-only kit used to read
    /// "Wallet Descriptor backed up" on a passkey Cube; it now reads incomplete
    /// for every shape, because the seed belongs in the Kit.
    ///
    /// The card and `cube_backup_completeness` are supposed to be the same rule
    /// stated twice. This is the row where they used to differ.
    #[test]
    fn a_descriptor_only_kit_is_never_complete() {
        let desc_only = MethodBackup {
            seed: false,
            descriptor: true,
        };
        assert!(!method_complete(&desc_only, true));
        assert!(!method_complete(&desc_only, false));
    }

    // ---- backup_overview presence rules (master F1) ----

    #[test]
    fn overview_absent_status_is_all_none() {
        let o = backup_overview(None);
        assert!(o.password.is_none());
        assert!(o.keychain.is_none());
        assert!(o.last_updated.is_none());
        assert!(!o.any_enabled());
    }

    #[test]
    fn overview_recipient_without_envelopes_never_counts_as_keychain() {
        // A registered recipient with an empty envelope set is NOT a backup
        // (master F1 — presence = restorable material, not a bare recipient).
        let st = status(false, false, None, Some(owner(&[], None)));
        let o = backup_overview(Some(&st));
        assert!(
            o.keychain.is_none(),
            "empty envelope set must not enable keychain"
        );
        assert!(!o.any_enabled());
    }

    #[test]
    fn overview_keychain_reads_envelope_kinds() {
        let st = status(
            false,
            false,
            None,
            Some(owner(&["seed", "descriptor"], None)),
        );
        let o = backup_overview(Some(&st));
        let kc = o.keychain.expect("keychain enabled by envelopes");
        assert!(kc.seed && kc.descriptor);
        assert!(
            o.password.is_none(),
            "no password blobs → no password method"
        );
    }

    #[test]
    fn overview_last_updated_is_the_later_of_the_two() {
        // Keychain sealed after the password kit → keychain timestamp wins.
        let st = status(
            true,
            true,
            Some("2026-05-01T00:00:00Z"),
            Some(owner(&["seed", "descriptor"], Some("2026-06-01T00:00:00Z"))),
        );
        let o = backup_overview(Some(&st));
        assert_eq!(o.last_updated.as_deref(), Some("2026-06-01T00:00:00Z"));
    }

    // ---- password-only regression (master F4): the original four states ----

    #[test]
    fn password_only_no_kit_is_create() {
        let st = status(false, false, None, None);
        let s = mnemonic_vault_state(&st);
        assert_eq!(s.title, "Back up your Cube Recovery Kit");
        assert_eq!(s.primary_mode, RecoveryKitMode::Create);
    }

    #[test]
    fn password_only_seed_only_with_vault_prompts_add_descriptor() {
        let st = status(true, false, Some("2026-05-01T00:00:00Z"), None);
        let s = mnemonic_vault_state(&st);
        assert_eq!(s.title, "Finish backing up your Recovery Kit");
        assert_eq!(s.primary_mode, RecoveryKitMode::AddDescriptor);
        assert_eq!(s.primary_label, "Add Wallet Descriptor");
        assert!(s.subtitle.contains("Wallet Descriptor"));
    }

    #[test]
    fn password_only_descriptor_only_prompts_add_seed() {
        let st = status(false, true, Some("2026-05-01T00:00:00Z"), None);
        let s = mnemonic_vault_state(&st);
        assert_eq!(s.title, "Finish backing up your Recovery Kit");
        assert_eq!(s.primary_mode, RecoveryKitMode::AddSeed);
        assert_eq!(s.primary_label, "Add Master Seed Phrase");
        assert!(s.subtitle.contains("Master Seed Phrase"));
    }

    #[test]
    fn password_only_both_halves_is_backed_up() {
        let st = status(true, true, Some("2026-05-08T14:36:50Z"), None);
        let s = mnemonic_vault_state(&st);
        assert_eq!(s.title, "Recovery Kit backed up");
        assert_eq!(s.primary_mode, RecoveryKitMode::Rotate);
        assert_eq!(s.primary_label, "Update");
        assert!(s.subtitle.contains("Last updated"));
        assert!(s.subtitle.contains("8 May 2026"));
    }

    #[test]
    fn backed_up_state_survives_spanish() {
        // The card reads its status word from `title`, so the title must stay
        // English; translating it once made a backed-up kit read "Incomplete".
        let st = status(true, true, Some("2026-05-08T14:36:50Z"), None);
        let s = coincube_ui::locale::render_in(coincube_ui::locale::Language::Spanish, || {
            mnemonic_vault_state(&st)
        });
        assert_eq!(s.title, "Recovery Kit backed up");
        assert_eq!(s.primary_label, "Update");
        assert!(s.subtitle.starts_with("Última actualización"));
    }

    #[test]
    fn password_only_seed_only_vaultless_is_backed_up() {
        // A seed-only kit on a vaultless cube is already complete.
        let st = status(true, false, Some("2026-05-01T00:00:00Z"), None);
        let s = recovery_kit_card_state(&backup_overview(Some(&st)), false, false, true);
        assert_eq!(s.title, "Recovery Kit backed up");
        assert_eq!(s.primary_mode, RecoveryKitMode::Rotate);
    }

    // ---- keychain-only (the shipped bug) ----

    #[test]
    fn keychain_only_full_cube_is_backed_up_with_pill_and_remove() {
        // Phone-sealed both halves, no password kit. This used to show "Create".
        let st = status(
            false,
            false,
            None,
            Some(owner(&["seed", "descriptor"], Some("2026-06-01T09:00:00Z"))),
        );
        let o = backup_overview(Some(&st));
        let s = mnemonic_vault_state(&st);
        assert_eq!(s.title, "Recovery Kit backed up");
        assert_eq!(s.primary_mode, RecoveryKitMode::Rotate);
        assert!(
            s.subtitle.contains("1 Jun 2026"),
            "timestamp from owner_self: {}",
            s.subtitle
        );
        // Keychain pill shows; password pill does not; Remove is offered.
        assert_eq!(backup_methods_present(Some(&st)), (false, true));
        assert!(o.any_enabled(), "has_kit → Remove button visible");
    }

    #[test]
    fn keychain_descriptor_only_on_vault_cube_misses_the_seed() {
        // Phone sealed only the descriptor; a mnemonic+vault cube needs the seed.
        let st = status(
            false,
            false,
            None,
            Some(owner(&["descriptor"], Some("2026-06-01T00:00:00Z"))),
        );
        let s = mnemonic_vault_state(&st);
        assert_eq!(s.title, "Finish backing up your Recovery Kit");
        assert_eq!(
            s.subtitle, "Your phone backup is missing the Master Seed Phrase.",
            "keychain gap must name the phone method + missing seed"
        );
        // No password method → the CTA re-seals via Rotate.
        assert_eq!(s.primary_mode, RecoveryKitMode::Rotate);
    }

    // ---- cross-method halves: never "backed up" (master F6) ----

    #[test]
    fn cross_method_halves_surface_both_gaps_and_are_never_backed_up() {
        // Password holds the seed only; keychain holds the descriptor only.
        // Neither method is independently complete for a mnemonic+vault cube,
        // so the Cube is NOT backed up (per-method conjunction, not a union).
        let st = status(
            true,
            false,
            Some("2026-05-01T00:00:00Z"),
            Some(owner(&["descriptor"], Some("2026-05-02T00:00:00Z"))),
        );
        let s = mnemonic_vault_state(&st);
        assert_eq!(s.title, "Finish backing up your Recovery Kit");
        // Both gaps listed, password first.
        assert_eq!(
            s.subtitle,
            "Your password backup is missing the Wallet Descriptor. \
             Your phone backup is missing the Master Seed Phrase."
        );
        // CTA closes the first (password) gap.
        assert_eq!(s.primary_mode, RecoveryKitMode::AddDescriptor);
        // Both pills present (presence, not completeness).
        assert_eq!(backup_methods_present(Some(&st)), (true, true));
    }

    // ---- both methods complete ----

    #[test]
    fn both_methods_complete_shows_two_pills_and_later_timestamp() {
        let st = status(
            true,
            true,
            Some("2026-05-01T00:00:00Z"),
            Some(owner(&["seed", "descriptor"], Some("2026-07-01T00:00:00Z"))),
        );
        let o = backup_overview(Some(&st));
        let s = mnemonic_vault_state(&st);
        assert_eq!(s.title, "Recovery Kit backed up");
        assert_eq!(backup_methods_present(Some(&st)), (true, true));
        // Later of the two timestamps (keychain).
        assert_eq!(o.last_updated.as_deref(), Some("2026-07-01T00:00:00Z"));
        assert!(s.subtitle.contains("1 Jul 2026"));
    }

    // ---- older API (owner_self None) → exact prior behavior ----

    #[test]
    fn older_api_without_owner_self_matches_password_only_states() {
        // owner_self absent on older APIs → keychain never enabled; the card
        // behaves exactly as the pre-keychain password-only card did.
        let complete = status(true, true, Some("2026-05-01T00:00:00Z"), None);
        assert_eq!(
            mnemonic_vault_state(&complete).title,
            "Recovery Kit backed up"
        );
        let absent = status(false, false, None, None);
        assert_eq!(
            mnemonic_vault_state(&absent).title,
            "Back up your Cube Recovery Kit"
        );
        assert!(backup_overview(Some(&absent)).keychain.is_none());
    }

    // ---- one card for both shapes (I11) ----

    /// The card no longer branches on shape, so a passkey Cube with a
    /// descriptor-only kit gets the same "finish backing up" treatment a
    /// mnemonic Cube does — where it used to be told it was done.
    #[test]
    fn a_descriptor_only_kit_reads_incomplete() {
        let st = status(false, true, Some("2026-05-01T00:00:00Z"), None);
        let s = recovery_kit_card_state(&backup_overview(Some(&st)), true, false, true);
        assert_eq!(s.title, "Finish backing up your Recovery Kit");
        assert!(s.subtitle.contains("Master Seed Phrase"));
        assert_eq!(s.primary_mode, RecoveryKitMode::AddSeed);
    }

    #[test]
    fn no_kit_is_create() {
        let st = status(false, false, None, None);
        let s = recovery_kit_card_state(&backup_overview(Some(&st)), true, false, true);
        assert_eq!(s.title, "Back up your Cube Recovery Kit");
        assert_eq!(s.primary_mode, RecoveryKitMode::Create);
    }

    // ---- unavailable status never implies a missing kit ----

    #[test]
    fn not_loaded_shows_loading_or_unavailable() {
        let loading = recovery_kit_card_state(&backup_overview(None), true, true, false);
        assert_eq!(loading.title, "Cube Recovery Kit");
        assert!(loading.subtitle.contains("Checking"));
        let idle = recovery_kit_card_state(&backup_overview(None), true, false, false);
        assert!(idle.subtitle.contains("status is unavailable"));
    }

    // ---- later_timestamp comparison ----

    #[test]
    fn later_timestamp_prefers_the_later_instant() {
        assert_eq!(
            later_timestamp(Some("2026-01-01T00:00:00Z"), Some("2026-02-01T00:00:00Z")).as_deref(),
            Some("2026-02-01T00:00:00Z")
        );
        assert_eq!(
            later_timestamp(Some("2026-03-01T00:00:00Z"), Some("2026-02-01T00:00:00Z")).as_deref(),
            Some("2026-03-01T00:00:00Z")
        );
        // Only one side present.
        assert_eq!(
            later_timestamp(Some("2026-03-01T00:00:00Z"), None).as_deref(),
            Some("2026-03-01T00:00:00Z")
        );
        assert_eq!(later_timestamp(None, None), None);
        // One side unparseable → prefer the parseable side.
        assert_eq!(
            later_timestamp(Some("not-a-date"), Some("2026-02-01T00:00:00Z")).as_deref(),
            Some("2026-02-01T00:00:00Z")
        );
    }

    /// Tenshu v175 hides Liquid (master §3 decision 2), so no escrow tier
    /// promises a keyholder a Liquid wallet. Restore "Liquid" in the Full Cube
    /// copy when Liquid reopens.
    #[test]
    fn escrow_copy_names_no_liquid_wallet() {
        assert!(escrow_copy(Some(EscrowTier::FullCube), true)
            .contains("restore the entire Cube — Spark and Vault."));
        for spark in [true, false] {
            for tier in [
                None,
                Some(EscrowTier::Off),
                Some(EscrowTier::VaultOnly),
                Some(EscrowTier::FullCube),
            ] {
                assert!(!escrow_copy(tier, spark).contains("Liquid"), "{:?}", tier);
            }
        }
    }

    /// Spark exists only where `features::spark` says so (Bitcoin and
    /// Regtest), so Full Cube elsewhere promises only the Vault.
    #[test]
    fn full_cube_escrow_copy_names_spark_only_where_spark_exists() {
        let elsewhere = escrow_copy(Some(EscrowTier::FullCube), false);
        assert!(!elsewhere.contains("Spark"), "{}", elsewhere);
        assert!(elsewhere.contains("restore the entire Cube, including its Vault."));
        for tier in [None, Some(EscrowTier::Off), Some(EscrowTier::VaultOnly)] {
            assert_eq!(escrow_copy(tier, true), escrow_copy(tier, false));
        }
    }

    fn assert_recovery_card_copy(
        inspection: &crate::app::view::shared::landing::capture::Inspection,
        visible: &[&str],
        hidden: &[&str],
    ) {
        for label in visible {
            assert!(inspection.contains(label), "missing card copy: {}", label);
        }
        for label in hidden {
            assert!(
                !inspection.contains(label),
                "unexpected card copy: {}",
                label
            );
        }
    }

    #[test]
    fn recovery_alert_cards_keep_recipients_and_confirmation_admission() {
        use crate::app::view::shared::landing::capture;
        use crate::services::coincube::{
            RecoveryRecipient, VaultMonitoringLevel, VaultMonitoringStatus,
        };
        use iced::advanced::widget::Id;

        #[derive(Default)]
        struct Case {
            name: &'static str,
            level: VaultMonitoringLevel,
            recipients: Vec<RecoveryRecipient>,
            unreachable: usize,
            submitting: bool,
            confirming: bool,
            escrow: &'static [&'static str],
            visible: &'static [&'static str],
            hidden: &'static [&'static str],
            toggle_enabled: bool,
            confirm_enabled: bool,
        }
        let cases = [
            Case {
                name: "alerts-off-with-keyholder",
                recipients: vec![RecoveryRecipient {
                    email: "keyholder@example.invalid".into(),
                    display_name: None,
                    role: VaultMemberRole::Keyholder,
                }],
                visible: &["Your keyholders will NOT be alerted"],
                hidden: &["Keyholders who'd be notified", "keyholder@example.invalid"],
                toggle_enabled: true,
                ..Case::default()
            },
            Case {
                name: "alerts-on-no-recipient",
                level: VaultMonitoringLevel::Heartbeat,
                unreachable: 1,
                visible: &[
                    "No one would be alerted",
                    "1 member of this Vault has no email",
                ],
                hidden: &["Your keyholders will NOT be alerted"],
                toggle_enabled: true,
                ..Case::default()
            },
            Case {
                name: "alerts-on-mixed-recipients",
                level: VaultMonitoringLevel::Heartbeat,
                recipients: vec![
                    RecoveryRecipient {
                        email: "keyholder@example.invalid".into(),
                        display_name: None,
                        role: VaultMemberRole::Keyholder,
                    },
                    RecoveryRecipient {
                        email: "beneficiary@example.invalid".into(),
                        display_name: None,
                        role: VaultMemberRole::Beneficiary,
                    },
                    RecoveryRecipient {
                        email: "named@example.invalid".into(),
                        display_name: Some("Nia Example".into()),
                        role: VaultMemberRole::Beneficiary,
                    },
                ],
                unreachable: 2,
                visible: &[
                    "keyholder@example.invalid",
                    "beneficiary@example.invalid — Beneficiary",
                    // A name follows the address, never alone.
                    "named@example.invalid · Nia Example — Beneficiary",
                    "2 members of this Vault have no email",
                ],
                hidden: &[
                    "No one would be alerted",
                    "keyholder@example.invalid — Keyholder",
                ],
                toggle_enabled: true,
                ..Case::default()
            },
            Case {
                name: "alerts-off-confirmation-ready",
                level: VaultMonitoringLevel::Heartbeat,
                confirming: true,
                visible: &["Turn off recovery alerts?", "Turn off", "Cancel"],
                hidden: &["This also deletes the encrypted recovery kit"],
                toggle_enabled: true,
                confirm_enabled: true,
                ..Case::default()
            },
            Case {
                name: "alerts-off-confirmation-busy",
                level: VaultMonitoringLevel::Full,
                submitting: true,
                confirming: true,
                escrow: &["descriptor", "seed"],
                visible: &[
                    "This also deletes the encrypted recovery kit",
                    "Turn off",
                    "Cancel",
                ],
                ..Case::default()
            },
        ];
        for (appearance, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            for case in &cases {
                let mut alerts = RecoveryAlerts::new();
                alerts.status = Some(VaultMonitoringStatus {
                    level: case.level,
                    escrowed_artifacts: Some(case.escrow.iter().map(|s| s.to_string()).collect()),
                    ..VaultMonitoringStatus::default()
                });
                alerts.recipients.notified = case.recipients.clone();
                alerts.recipients.unreachable = case.unreachable;
                alerts.submitting = case.submitting;
                alerts.confirming_alerts_off = case.confirming;
                let inspection = capture::inspect(
                    case.name,
                    recovery_alerts_card(&alerts, true),
                    (1024, 768),
                    appearance,
                    theme,
                );
                assert_recovery_card_copy(&inspection, case.visible, case.hidden);
                assert_eq!(
                    inspection.has_focus(Id::new(ALERTS_TOGGLE_ID)),
                    case.toggle_enabled,
                    "{}",
                    case.name
                );
                assert_eq!(
                    inspection.has_focus(Id::new(ALERTS_OFF_CONFIRM_ID)),
                    case.confirm_enabled,
                    "{}",
                    case.name
                );
                assert_eq!(
                    inspection.has_focus(Id::new(ALERTS_OFF_CANCEL_ID)),
                    case.confirming,
                    "{}",
                    case.name
                );
            }
        }
    }

    use crate::app::settings::RecoveryKitFileRecord;

    const NO_KIT_PHRASE_LINE: &str =
        "If you lose this device, you'd need your recovery phrase to get this Cube back.";
    const NO_KIT_VAULT_LINE: &str =
        "If you lose this device, you'd need your recovery phrase and Vault descriptor";
    const VAULT_CHANGED_LINE: &str = "This Cube's Vault changed after the kit was saved.";
    const VAULT_NOT_INCLUDED_LINE: &str = "Doesn't include this Cube's Vault yet.";

    fn file_record(descriptor: Option<&str>) -> RecoveryKitFileRecord {
        RecoveryKitFileRecord {
            saved_at: 1_700_000_000,
            descriptor_fingerprint: descriptor.map(str::to_string),
            vault_fingerprint: None,
        }
    }

    /// The facts Settings reads for Connect's `status` and this device's
    /// record, with no status request in flight.
    fn facts_for(
        has_vault: bool,
        live: Option<&str>,
        status: Option<&RecoveryKitStatus>,
        drift: DescriptorDrift,
        device: &DeviceKitRecord<'_>,
    ) -> KitFacts {
        let overview = backup_overview(status);
        settings_kit_facts(
            has_vault,
            live,
            status.map(|_| &overview),
            &drift,
            device,
            false,
        )
    }

    fn badge_for(
        has_vault: bool,
        live: Option<&str>,
        status: Option<&RecoveryKitStatus>,
        drift: DescriptorDrift,
        device: &DeviceKitRecord<'_>,
    ) -> KitBadge {
        kit_badge(facts_for(has_vault, live, status, drift, device))
    }

    #[test]
    fn settings_badge_follows_connects_answer_and_the_live_descriptor() {
        let none = DeviceKitRecord::default();
        let calm = DescriptorDrift::default();
        let badge = |has_vault, st: &RecoveryKitStatus, drift| {
            badge_for(has_vault, Some("live"), Some(st), drift, &none)
        };
        // No kit on Connect and no file.
        let absent = status(false, false, None, None);
        assert_eq!(badge(false, &absent, calm), KitBadge::NoKit);
        assert_eq!(badge(true, &absent, calm), KitBadge::NoKit);
        // A seed-only kit: neutral without a Vault, a warning with one.
        let seed_only = status(true, false, None, None);
        assert_eq!(badge(false, &seed_only, calm), KitBadge::PartialNoVault);
        assert_eq!(
            badge(true, &seed_only, calm),
            KitBadge::PartialVaultNotCovered
        );
        // Seed and descriptor: Full, until the descriptor drifts.
        let full = status(true, true, None, None);
        assert_eq!(badge(true, &full, calm), KitBadge::Full);
        let password_drift = DescriptorDrift {
            password: true,
            keychain: false,
        };
        assert_eq!(
            badge(true, &full, password_drift),
            KitBadge::PartialVaultChanged
        );
        // One current copy is enough: the phone still holds the Vault.
        let both = status(true, true, None, Some(owner(&["seed", "descriptor"], None)));
        assert_eq!(badge(true, &both, password_drift), KitBadge::Full);
        // The seed in one copy and the descriptor in the other: a kit, and
        // no copy that brings back the Vault.
        let split = status(true, false, None, Some(owner(&["descriptor"], None)));
        assert_eq!(badge(true, &split, calm), KitBadge::PartialVaultNotCovered);
    }

    #[test]
    fn a_descriptor_held_with_no_seed_reads_no_kit_in_settings() {
        let none = DeviceKitRecord::default();
        for st in [
            // An older passkey kit.
            status(false, true, None, None),
            // A Vault-only phone key.
            status(false, false, None, Some(owner(&["descriptor"], None))),
        ] {
            let facts = facts_for(
                true,
                Some("live"),
                Some(&st),
                DescriptorDrift::default(),
                &none,
            );
            assert_eq!(facts.kit, KitPresence::Absent);
            assert!(facts.descriptor_without_seed);
            assert_eq!(kit_badge(facts), KitBadge::NoKit);
            // The phrase-only line: the descriptor is held.
            assert_eq!(facts.settings_line(), Some(NO_KIT_PHRASE_LINE));
            assert_eq!(kit_badge(facts).settings_action(), Some(KitAction::Create));
        }
        // Nothing held at all, with a Vault: the line names the descriptor.
        let facts = facts_for(
            true,
            Some("live"),
            Some(&status(false, false, None, None)),
            DescriptorDrift::default(),
            &none,
        );
        assert!(facts
            .settings_line()
            .is_some_and(|line| line.starts_with(NO_KIT_VAULT_LINE)));
    }

    #[test]
    fn create_starts_a_flow_that_adds_the_seed_to_a_seedless_copy() {
        let mode = |st: &RecoveryKitStatus| {
            let overview = backup_overview(Some(st));
            let state = recovery_kit_card_state(&overview, true, false, true);
            (
                state.primary_mode,
                kit_action_mode(Some(KitAction::Create), &overview, state.primary_mode),
            )
        };
        // A password kit with a descriptor and no seed already starts Add
        // seed, and keeps it.
        assert_eq!(
            mode(&status(false, true, None, None)),
            (RecoveryKitMode::AddSeed, RecoveryKitMode::AddSeed)
        );
        // A phone copy with no seed starts a re-seal at its tier, which may
        // add no seed. Create starts a new kit instead.
        assert_eq!(
            mode(&status(
                false,
                false,
                None,
                Some(owner(&["descriptor"], None))
            )),
            (RecoveryKitMode::Rotate, RecoveryKitMode::Create)
        );
        // No kit at all: Create, as before.
        assert_eq!(
            mode(&status(false, false, None, None)),
            (RecoveryKitMode::Create, RecoveryKitMode::Create)
        );
        // Update and the plain button keep the state's own flow.
        let seed_only = backup_overview(Some(&status(true, false, None, None)));
        for action in [Some(KitAction::Update), None] {
            assert_eq!(
                kit_action_mode(action, &seed_only, RecoveryKitMode::AddDescriptor),
                RecoveryKitMode::AddDescriptor
            );
        }
    }

    #[test]
    fn settings_badge_reads_this_devices_record_until_connect_answers() {
        let calm = DescriptorDrift::default();
        let badge = |has_vault, live, device: &DeviceKitRecord<'_>| {
            badge_for(has_vault, live, None, calm, device)
        };
        // Nothing recorded.
        assert_eq!(
            badge(true, Some("live"), &DeviceKitRecord::default()),
            KitBadge::NoKit
        );
        // A password kit this device knows of, with no descriptor saved
        // from here and no answer from Connect yet: with a Vault, whether
        // the kit holds it is not known.
        let unreconciled = DeviceKitRecord {
            password_kit: true,
            ..Default::default()
        };
        assert_eq!(badge(false, None, &unreconciled), KitBadge::PartialNoVault);
        assert_eq!(
            badge(true, Some("live"), &unreconciled),
            KitBadge::NotChecked
        );
        // What Connect last said stands in for it while signed out.
        let holds = |answer| DeviceKitRecord {
            connect: Some(answer),
            ..unreconciled
        };
        assert_eq!(
            badge(
                true,
                Some("live"),
                &holds(ConnectKitHolds::SeedAndDescriptor)
            ),
            KitBadge::Full
        );
        assert_eq!(
            badge(true, Some("live"), &holds(ConnectKitHolds::Seed)),
            KitBadge::PartialVaultNotCovered
        );
        assert_eq!(
            badge(true, Some("live"), &holds(ConnectKitHolds::Nothing)),
            KitBadge::NoKit
        );
        assert_eq!(
            badge(true, Some("live"), &holds(ConnectKitHolds::DescriptorOnly)),
            KitBadge::NoKit
        );
        assert_eq!(
            badge(true, Some("live"), &holds(ConnectKitHolds::Unknown)),
            KitBadge::NotChecked
        );
        // A descriptor this device saved: Full while it matches the live
        // Vault, or while no live descriptor is known. A cube backed up by
        // an older build has the slot and not the flag.
        let saved = DeviceKitRecord {
            password_descriptor: Some("live"),
            ..Default::default()
        };
        assert_eq!(badge(true, Some("live"), &saved), KitBadge::Full);
        assert_eq!(badge(true, None, &saved), KitBadge::Full);
        assert_eq!(
            badge(true, Some("changed"), &saved),
            KitBadge::PartialVaultChanged
        );
        // A phone copy alone may hold no seed: not checked.
        let phone = DeviceKitRecord {
            phone_descriptor: Some("live"),
            ..Default::default()
        };
        assert_eq!(badge(true, Some("live"), &phone), KitBadge::NotChecked);
    }

    #[test]
    fn settings_is_not_checked_while_the_first_status_check_runs() {
        let calm = DescriptorDrift::default();
        let checking = |device: &DeviceKitRecord<'_>| {
            kit_badge(settings_kit_facts(
                true,
                Some("live"),
                None,
                &calm,
                device,
                true,
            ))
        };
        // No record either way, and the answer on its way: not "No kit".
        assert_eq!(checking(&DeviceKitRecord::default()), KitBadge::NotChecked);
        assert_eq!(
            badge_for(true, Some("live"), None, calm, &DeviceKitRecord::default()),
            KitBadge::NoKit,
            "with no check running, nothing recorded is no kit"
        );
        // A record either way is not overridden by a check in flight.
        let gone = DeviceKitRecord {
            connect: Some(ConnectKitHolds::Nothing),
            ..Default::default()
        };
        assert_eq!(checking(&gone), KitBadge::NoKit);
        let saved = DeviceKitRecord {
            password_descriptor: Some("live"),
            ..Default::default()
        };
        assert_eq!(checking(&saved), KitBadge::Full);
        let file = file_record(None);
        let filed = DeviceKitRecord {
            file: Some(&file),
            ..Default::default()
        };
        assert_eq!(checking(&filed), KitBadge::PartialVaultNotCovered);
    }

    #[test]
    fn settings_is_not_checked_when_the_status_is_unavailable_and_nothing_local_decides() {
        let calm = DescriptorDrift::default();
        // Registered, never reconciled, no local sign, and the status load
        // failed: a seed-only phone copy would look exactly like this.
        let registered = DeviceKitRecord {
            connect_registered: true,
            ..Default::default()
        };
        for has_vault in [false, true] {
            let facts = facts_for(has_vault, Some("live"), None, calm, &registered);
            assert_eq!(facts.kit, KitPresence::Unknown);
            assert_eq!(kit_badge(facts), KitBadge::NotChecked);
            assert_eq!(facts.settings_line(), None);
            assert_eq!(kit_badge(facts).settings_action(), None);
            // A Cube that never registered: Connect cannot hold a kit.
            let facts = facts_for(
                has_vault,
                Some("live"),
                None,
                calm,
                &DeviceKitRecord::default(),
            );
            assert_eq!(kit_badge(facts), KitBadge::NoKit);
            assert_eq!(kit_badge(facts).settings_action(), Some(KitAction::Create));
        }
        // Once the status loads and finds none, it is No kit with Create.
        let absent = status(false, false, None, None);
        let facts = facts_for(true, Some("live"), Some(&absent), calm, &registered);
        assert_eq!(kit_badge(facts), KitBadge::NoKit);
        assert_eq!(kit_badge(facts).settings_action(), Some(KitAction::Create));
    }

    #[test]
    fn a_live_drift_outranks_a_reconciled_true_in_settings() {
        // Connect reported a descriptor, and this device saved one that the
        // live Vault no longer matches.
        let device = DeviceKitRecord {
            password_kit: true,
            password_descriptor: Some("saved"),
            connect: Some(ConnectKitHolds::SeedAndDescriptor),
            ..Default::default()
        };
        let full = status(true, true, None, None);
        let drift = descriptor_drift(Some("live"), true, Some("saved"), false, None);
        assert!(drift.password);
        // With Connect's status loaded.
        let facts = facts_for(true, Some("live"), Some(&full), drift, &device);
        assert_eq!(kit_badge(facts), KitBadge::PartialVaultChanged);
        assert_eq!(facts.settings_line(), Some(VAULT_CHANGED_LINE));
        // And before it loads.
        assert_eq!(
            badge_for(
                true,
                Some("live"),
                None,
                DescriptorDrift::default(),
                &device
            ),
            KitBadge::PartialVaultChanged
        );
        // No drift: Full either way.
        let calm = descriptor_drift(Some("saved"), true, Some("saved"), false, None);
        assert_eq!(
            badge_for(true, Some("saved"), Some(&full), calm, &device),
            KitBadge::Full
        );
        assert_eq!(
            badge_for(true, Some("saved"), None, calm, &device),
            KitBadge::Full
        );
    }

    #[test]
    fn settings_and_the_launcher_agree_once_the_status_has_loaded() {
        use crate::app::settings::{CubeSettings, VaultIdentity, WalletId};
        use coincube_core::miniscript::bitcoin::Network;
        let statuses = [
            (status(false, false, None, None), KitBadge::NoKit),
            (
                status(true, false, None, None),
                KitBadge::PartialVaultNotCovered,
            ),
            (status(true, true, None, None), KitBadge::Full),
            (
                status(
                    true,
                    false,
                    None,
                    Some(owner(&["seed", "descriptor"], None)),
                ),
                KitBadge::Full,
            ),
            (
                status(true, false, None, Some(owner(&["descriptor"], None))),
                KitBadge::PartialVaultNotCovered,
            ),
            // A phone copy alone, made on another device.
            (
                status(false, false, None, Some(owner(&["seed"], None))),
                KitBadge::PartialVaultNotCovered,
            ),
            // A descriptor with no seed is not a kit, in either copy.
            (status(false, true, None, None), KitBadge::NoKit),
            (
                status(false, false, None, Some(owner(&["descriptor"], None))),
                KitBadge::NoKit,
            ),
        ];
        let with_vault = || {
            CubeSettings::new("C".to_string(), Network::Bitcoin).with_vault(VaultIdentity {
                wallet_id: WalletId::new("vault".to_string(), Some(1)),
                fingerprint: Some("aaaaaaaa".to_string()),
            })
        };
        for (st, expected) in &statuses {
            // A kit this device never saved a descriptor to: made elsewhere,
            // or restored here.
            let mut cube = with_vault();
            // What the status load persists.
            cube.recovery_kit_password_backed_up = st.has_recovery_kit;
            cube.recovery_kit_connect_holds = Some(backup_overview(Some(st)).connect_holds());
            let settings = badge_for(
                true,
                Some("live"),
                Some(st),
                DescriptorDrift::default(),
                &cube.device_kit_record(),
            );
            assert_eq!(settings, *expected);
            assert_eq!(cube.recovery_kit_badge(), settings, "the Launcher");
            // Signed out afterwards, Settings reads the same record.
            assert_eq!(
                badge_for(
                    true,
                    Some("live"),
                    None,
                    DescriptorDrift::default(),
                    &cube.device_kit_record(),
                ),
                settings,
                "Settings without Connect"
            );
        }

        // A kit removed from another device, with this device's digests and
        // flag left behind: no kit on both screens.
        let gone = status(false, false, None, None);
        let mut cube = with_vault();
        cube.recovery_kit_last_backed_up_descriptor_fingerprint = Some("live".to_string());
        cube.recovery_kit_last_backed_up_keychain_descriptor_fingerprint = Some("live".to_string());
        cube.recovery_kit_password_backed_up = gone.has_recovery_kit;
        cube.recovery_kit_connect_holds = Some(backup_overview(Some(&gone)).connect_holds());
        for connect in [Some(&gone), None] {
            assert_eq!(
                badge_for(
                    true,
                    Some("live"),
                    connect,
                    DescriptorDrift::default(),
                    &cube.device_kit_record(),
                ),
                KitBadge::NoKit
            );
        }
        assert_eq!(cube.recovery_kit_badge(), KitBadge::NoKit);
    }

    #[test]
    fn settings_badge_counts_a_kit_saved_only_as_a_file() {
        let calm = DescriptorDrift::default();
        let absent = status(false, false, None, None);
        let seed_file = file_record(None);
        let full_file = file_record(Some("live"));
        let seed_only = DeviceKitRecord {
            file: Some(&seed_file),
            ..Default::default()
        };
        let full = DeviceKitRecord {
            file: Some(&full_file),
            ..Default::default()
        };
        // Connect has nothing, or has not answered: the file still counts.
        for connect in [Some(&absent), None] {
            assert_eq!(
                badge_for(false, None, connect, calm, &seed_only),
                KitBadge::PartialNoVault
            );
            assert_eq!(
                badge_for(true, Some("live"), connect, calm, &seed_only),
                KitBadge::PartialVaultNotCovered
            );
            assert_eq!(
                badge_for(true, Some("live"), connect, calm, &full),
                KitBadge::Full
            );
            // The Vault's descriptor changed after the file was saved.
            assert_eq!(
                badge_for(true, Some("changed"), connect, calm, &full),
                KitBadge::PartialVaultChanged
            );
        }
        // A seed-only kit on Connect and a full file: the file covers it.
        let seed_on_connect = status(true, false, None, None);
        assert_eq!(
            badge_for(true, Some("live"), Some(&seed_on_connect), calm, &full),
            KitBadge::Full
        );
    }

    #[test]
    fn recovery_kit_cards_keep_status_details_and_action_admission() {
        use crate::app::view::shared::landing::capture;
        use iced::advanced::widget::Id;

        struct Case {
            name: &'static str,
            no_vault: bool,
            status: Option<RecoveryKitStatus>,
            file: Option<RecoveryKitFileRecord>,
            loading: bool,
            stale: bool,
            drift: DescriptorDrift,
            imported_unknown: bool,
            badge: KitBadge,
            visible: &'static [&'static str],
            hidden: &'static [&'static str],
            /// The exact label on the row's main button.
            action: &'static str,
            primary_enabled: bool,
            remove_enabled: bool,
        }
        impl Default for Case {
            fn default() -> Self {
                Self {
                    name: "",
                    no_vault: false,
                    status: None,
                    file: None,
                    loading: false,
                    stale: false,
                    drift: DescriptorDrift::default(),
                    imported_unknown: false,
                    badge: KitBadge::NoKit,
                    visible: &[],
                    hidden: &[],
                    action: "",
                    primary_enabled: false,
                    remove_enabled: false,
                }
            }
        }
        let cases = [
            Case {
                name: "kit-loading",
                loading: true,
                badge: KitBadge::NotChecked,
                visible: &["Not checked", "Checking…"],
                hidden: &["Remove…", "No kit", NO_KIT_VAULT_LINE],
                action: "Refresh status",
                ..Case::default()
            },
            // The status could not be loaded and nothing here decides: the
            // card is only reached for a registered Cube, which Connect may
            // hold a kit for.
            Case {
                name: "kit-unavailable",
                badge: KitBadge::NotChecked,
                visible: &["Not checked", "Status unavailable"],
                hidden: &["Remove…", "No kit", NO_KIT_VAULT_LINE],
                action: "Refresh status",
                primary_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-not-created",
                status: Some(status(false, false, None, None)),
                badge: KitBadge::NoKit,
                visible: &["No kit", NO_KIT_VAULT_LINE],
                hidden: &[
                    "Protected by:",
                    "Remove…",
                    "Not set up",
                    "Set up Recovery Kit…",
                ],
                action: "Create Recovery Kit…",
                primary_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-seed-only-no-vault",
                no_vault: true,
                status: Some(status(true, false, None, None)),
                badge: KitBadge::PartialNoVault,
                visible: &[
                    "Partial",
                    "Master seed only. No Vault yet.",
                    "Protected by: Password",
                    "Remove…",
                ],
                hidden: &["Update Recovery Kit…", "Create Recovery Kit…"],
                action: "Update",
                primary_enabled: true,
                remove_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-vault-not-covered",
                status: Some(status(true, false, None, None)),
                badge: KitBadge::PartialVaultNotCovered,
                visible: &[
                    "Partial",
                    VAULT_NOT_INCLUDED_LINE,
                    "Your password backup is missing the Wallet Descriptor.",
                    "Remove…",
                ],
                hidden: &["Incomplete", "Add Wallet Descriptor", VAULT_CHANGED_LINE],
                action: "Update Recovery Kit…",
                primary_enabled: true,
                remove_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-password-complete",
                status: Some(status(true, true, None, None)),
                badge: KitBadge::Full,
                visible: &[
                    "Full",
                    "Master seed and Vault descriptor",
                    "Protected by: Password",
                    "Remove…",
                ],
                hidden: &["Backed up", "Update Recovery Kit…"],
                action: "Update",
                primary_enabled: true,
                remove_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-split-methods",
                status: Some(status(
                    true,
                    false,
                    None,
                    Some(owner(&["descriptor"], None)),
                )),
                badge: KitBadge::PartialVaultNotCovered,
                visible: &[
                    "Partial",
                    VAULT_NOT_INCLUDED_LINE,
                    "Protected by: Password · Mobile",
                    "Password holds: Master Seed Phrase",
                    "Mobile holds: Wallet Descriptor",
                ],
                hidden: &["Incomplete"],
                action: "Update Recovery Kit…",
                primary_enabled: true,
                remove_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-stale",
                status: Some(status(true, true, None, None)),
                stale: true,
                badge: KitBadge::Full,
                visible: &[
                    "Full",
                    "Last known state",
                    "Showing the last known Recovery Kit state",
                ],
                hidden: &["Remove…"],
                action: "Refresh status",
                primary_enabled: true,
                ..Case::default()
            },
            // The Vault changed after a full kit: its own amber line, and
            // nothing under it that says the kit holds the Vault.
            Case {
                name: "kit-descriptor-drift",
                status: Some(status(true, true, None, None)),
                drift: DescriptorDrift {
                    password: true,
                    keychain: false,
                },
                badge: KitBadge::PartialVaultChanged,
                visible: &[
                    "Partial",
                    VAULT_CHANGED_LINE,
                    "Your password backup's Wallet Descriptor is out of date",
                    "Your password descriptor is out of sync",
                ],
                hidden: &["Out of date", "Update now", VAULT_NOT_INCLUDED_LINE],
                action: "Update Recovery Kit…",
                primary_enabled: true,
                remove_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-imported-unknown",
                status: Some(status(true, true, None, None)),
                imported_unknown: true,
                badge: KitBadge::Full,
                visible: &["Full", "Connect and refresh this Bitcoin wallet", "Remove…"],
                action: "Update",
                remove_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-loaded-refreshing",
                status: Some(status(true, true, None, None)),
                loading: true,
                badge: KitBadge::Full,
                visible: &["Full", "Checking…", "Protected by: Password"],
                hidden: &["Remove…"],
                action: "Update",
                ..Case::default()
            },
            // A kit saved only as a file: the badge counts it, and Connect's
            // own action stays a plain button.
            Case {
                name: "kit-file-only",
                status: Some(status(false, false, None, None)),
                file: Some(file_record(Some("live"))),
                badge: KitBadge::Full,
                visible: &["Full", "Master seed and Vault descriptor"],
                hidden: &["Create Recovery Kit…", "Remove…", "No kit"],
                action: "Set up Recovery Kit…",
                primary_enabled: true,
                ..Case::default()
            },
            // A descriptor with no seed is not a kit. The line is the
            // phrase-only one, and Create starts the flow that adds the seed.
            Case {
                name: "kit-descriptor-only-password",
                status: Some(status(false, true, None, None)),
                badge: KitBadge::NoKit,
                visible: &[
                    "No kit",
                    NO_KIT_PHRASE_LINE,
                    "Your password backup is missing the Master Seed Phrase.",
                    "Remove…",
                ],
                hidden: &["Partial", "Add Master Seed Phrase", NO_KIT_VAULT_LINE],
                action: "Create Recovery Kit…",
                primary_enabled: true,
                remove_enabled: true,
                ..Case::default()
            },
            Case {
                name: "kit-descriptor-only-phone",
                status: Some(status(
                    false,
                    false,
                    None,
                    Some(owner(&["descriptor"], None)),
                )),
                badge: KitBadge::NoKit,
                visible: &["No kit", NO_KIT_PHRASE_LINE, "Protected by: Mobile"],
                hidden: &["Partial", "Finish backing up", NO_KIT_VAULT_LINE],
                action: "Create Recovery Kit…",
                primary_enabled: true,
                remove_enabled: true,
                ..Case::default()
            },
        ];
        for (appearance, theme) in [
            ("dark", theme::Theme::dark()),
            ("light", theme::Theme::light()),
        ] {
            for case in &cases {
                let has_vault = !case.no_vault;
                let overview = backup_overview(case.status.as_ref());
                let facts = settings_kit_facts(
                    has_vault,
                    Some("live"),
                    case.status.as_ref().map(|_| &overview),
                    &case.drift,
                    &DeviceKitRecord {
                        file: case.file.as_ref(),
                        connect_registered: true,
                        ..Default::default()
                    },
                    case.loading,
                );
                let badge = kit_badge(facts);
                assert_eq!(badge, case.badge, "{}", case.name);
                let (card, accent) = recovery_kit_card(
                    has_vault,
                    case.status.as_ref(),
                    case.loading,
                    case.stale,
                    case.drift,
                    case.imported_unknown,
                    badge,
                    ConnectCopyControl::Hidden,
                    ChainId::Bitcoin,
                    kit_row_head(&facts),
                );
                let inspection = capture::inspect(case.name, card, (1024, 768), appearance, theme);
                assert_recovery_card_copy(&inspection, case.visible, case.hidden);
                // The line under the badge says what the kit holds, so no
                // second line repeats or contradicts it.
                assert!(!inspection.contains("Includes:"), "{}", case.name);
                assert_eq!(
                    inspection
                        .text
                        .iter()
                        .filter(|(value, _)| value == case.action)
                        .count(),
                    1,
                    "{}: one {:?} button",
                    case.name,
                    case.action
                );
                // The accent action is the badge's own: Create with no kit,
                // Update for a Vault no kit covers, and no other.
                let offered = badge.settings_action().map(|action| action.label());
                assert_eq!(
                    accent,
                    offered == Some(case.action),
                    "{}: accent",
                    case.name
                );
                for label in ["Create Recovery Kit…", "Update Recovery Kit…"] {
                    if case.action != label {
                        assert!(!inspection.contains(label), "{}: {}", case.name, label);
                    }
                }
                assert_eq!(
                    inspection.has_focus(Id::new(KIT_PRIMARY_ID)),
                    case.primary_enabled,
                    "{}",
                    case.name
                );
                assert_eq!(
                    inspection.has_focus(Id::new(KIT_REMOVE_ID)),
                    case.remove_enabled,
                    "{}",
                    case.name
                );
            }
        }
    }

    /// A cache for a Cube with no Vault that has no session with Connect.
    fn signed_out_cache() -> cache::Cache {
        use crate::app::state::preferences::BalancePrivacy;
        use crate::app::view::nav::shell::capture_tests;
        let mut cache = capture_tests::cache(false, BalancePrivacy::Shown);
        cache.has_vault = false;
        cache.has_imported_bitcoin = false;
        cache.connect_authenticated = false;
        cache.restorable_connect_session = false;
        cache
    }

    /// The same Cube signed in and registered, so the Recovery Kit row
    /// offers its own actions.
    fn signed_in_cache() -> cache::Cache {
        let mut cache = signed_out_cache();
        cache.connect_authenticated = true;
        cache.current_cube_server_id = Some(7);
        cache
    }

    fn kit_with(status: Option<RecoveryKitStatus>) -> RecoveryKit {
        let mut kit = RecoveryKit::new();
        kit.status = status;
        kit
    }

    /// The Backup page with its Recovery Kit row.
    fn backup_page(
        cache: &cache::Cache,
        kit: &RecoveryKit,
        scenario: &str,
    ) -> crate::app::view::shared::landing::capture::Inspection {
        use crate::app::view::shared::landing::capture;
        capture::inspect(
            scenario,
            recovery_overview(cache, false, Some(kit), None),
            (1440, 900),
            "dark",
            coincube_ui::theme::Theme::dark(),
        )
    }

    /// The Backup page as a signed-out Cube sees it.
    fn signed_out_backup_page(
        cache: &cache::Cache,
        scenario: &str,
    ) -> crate::app::view::shared::landing::capture::Inspection {
        backup_page(cache, &RecoveryKit::new(), scenario)
    }

    #[test]
    fn the_kit_badge_shows_signed_out_from_this_devices_record() {
        let mut cache = signed_out_cache();

        // No record at all: No kit, and signing in is still the way on.
        let page = signed_out_backup_page(&cache, "kit-signed-out-none");
        for copy in [
            "Recovery Kit",
            "No kit",
            NO_KIT_PHRASE_LINE,
            "Sign in required",
            "Sign in",
        ] {
            assert!(page.contains(copy), "missing {:?}", copy);
        }
        assert!(!page.contains("Encrypted copy kept with your Connect account."));

        // A kit file saved from this device, and nothing on Connect.
        cache.recovery_kit_file = Some(file_record(None));
        let page = signed_out_backup_page(&cache, "kit-signed-out-file");
        assert!(page.contains("Partial") && page.contains("Master seed only. No Vault yet."));
        assert!(!page.contains("No kit"));

        // A Vault the file does not hold.
        cache.has_vault = true;
        let page = signed_out_backup_page(&cache, "kit-signed-out-uncovered");
        assert!(page.contains("Partial") && page.contains(VAULT_NOT_INCLUDED_LINE));

        // A kit an older build pushed to Connect, with its descriptor.
        cache.recovery_kit_file = None;
        cache.recovery_kit_last_backed_up_descriptor_fingerprint = Some("saved".to_string());
        let page = signed_out_backup_page(&cache, "kit-signed-out-older-build");
        assert!(page.contains("Full") && page.contains("Master seed and Vault descriptor"));
    }

    #[test]
    fn the_cache_mirror_gives_settings_the_record_the_launcher_reads() {
        // A kit uploaded when the Cube was created counts until Connect has
        // been asked once.
        let mut cache = signed_out_cache();
        cache.created_with_recovery_kit = true;
        let record = device_kit_record(&cache);
        assert!(record.creation_kit && record.connect.is_none());
        let page = signed_out_backup_page(&cache, "kit-mirror-creation");
        assert!(page.contains("Partial") && page.contains("Master seed only. No Vault yet."));
        assert!(!page.contains("No kit"));
        // Once Connect has answered that nothing is there, it does not.
        cache.recovery_kit_connect_holds = Some(ConnectKitHolds::Nothing);
        let page = signed_out_backup_page(&cache, "kit-mirror-creation-removed");
        assert!(page.contains("No kit") && !page.contains("Partial"));

        // A passkey Cube's password kit may hold no seed.
        let mut cache = signed_out_cache();
        cache.recovery_kit_password_backed_up = true;
        assert!(signed_out_backup_page(&cache, "kit-mirror-password").contains("Partial"));
        cache.passkey_cube = true;
        assert!(device_kit_record(&cache).passkey_cube);
        assert!(signed_out_backup_page(&cache, "kit-mirror-passkey").contains("Not checked"));

        // Every mirrored field reaches the record.
        let mut cache = signed_out_cache();
        cache.recovery_kit_password_backed_up = true;
        cache.recovery_kit_last_backed_up_descriptor_fingerprint = Some("pw".to_string());
        cache.recovery_kit_last_backed_up_keychain_descriptor_fingerprint =
            Some("phone".to_string());
        cache.recovery_kit_connect_holds = Some(ConnectKitHolds::Seed);
        cache.recovery_kit_file = Some(file_record(Some("file")));
        let record = device_kit_record(&cache);
        assert!(record.password_kit && !record.connect_registered);
        assert_eq!(record.password_descriptor, Some("pw"));
        assert_eq!(record.phone_descriptor, Some("phone"));
        assert_eq!(record.connect, Some(ConnectKitHolds::Seed));
        assert_eq!(record.file, cache.recovery_kit_file.as_ref());

        // Registered when settings.json was last read, or known to Connect
        // in this session.
        let mut cache = signed_out_cache();
        assert!(!device_kit_record(&cache).connect_registered);
        assert!(signed_out_backup_page(&cache, "kit-mirror-unregistered").contains("No kit"));
        cache.connect_registered = true;
        assert!(device_kit_record(&cache).connect_registered);
        let page = signed_out_backup_page(&cache, "kit-mirror-registered");
        assert!(page.contains("Not checked") && !page.contains("No kit"));
        let mut cache = signed_out_cache();
        cache.current_cube_server_id = Some(7);
        assert!(device_kit_record(&cache).connect_registered);
    }

    #[test]
    fn recovery_kit_row_shows_mobile_for_phone_only_status() {
        // CDSK-58: after "Use my phone" and the status reload, Connect reports
        // only the owner-self (phone) copy. The row must read it as a kit
        // protected by Mobile, with nothing offering to create or set one up.
        let ts = Some("2026-12-10T05:00:00Z");
        let mut cache = signed_in_cache();
        let cases = [
            (
                false,
                status(false, false, None, Some(owner(&["seed"], ts))),
            ),
            (
                true,
                status(false, false, None, Some(owner(&["seed", "descriptor"], ts))),
            ),
        ];
        for (has_vault, phone_only) in cases {
            cache.has_vault = has_vault;
            let overview = backup_overview(Some(&phone_only));
            assert!(overview.password.is_none() && overview.keychain.is_some());
            let card = recovery_kit_card_state(&overview, has_vault, false, true);
            assert_eq!(card.title, "Recovery Kit backed up", "vault: {}", has_vault);
            assert_eq!(card.primary_mode, RecoveryKitMode::Rotate);

            let page = backup_page(
                &cache,
                &kit_with(Some(phone_only)),
                &format!("kit-phone-only-vault-{}", has_vault),
            );
            assert!(
                page.contains("Protected by: Mobile"),
                "vault: {}",
                has_vault
            );
            for absent in [
                "Protected by: Password",
                "No kit",
                "Create Recovery Kit…",
                "Set up Recovery Kit…",
                "Finish backing up",
            ] {
                assert!(!page.contains(absent), "vault: {}: {:?}", has_vault, absent);
            }
        }

        // "Both": the password kit and the phone copy.
        cache.has_vault = true;
        let both = status(true, true, ts, Some(owner(&["seed", "descriptor"], ts)));
        let page = backup_page(&cache, &kit_with(Some(both)), "kit-phone-and-password");
        assert!(page.contains("Protected by: Password · Mobile"));
        for absent in ["No kit", "Create Recovery Kit…", "Set up Recovery Kit…"] {
            assert!(!page.contains(absent), "both: {:?}", absent);
        }
    }

    #[test]
    fn settings_shows_not_checked_for_a_kit_it_cannot_judge() {
        // A kit made on another device, a Vault, and no word from Connect.
        let mut cache = signed_out_cache();
        cache.has_vault = true;
        cache.recovery_kit_password_backed_up = true;
        let page = signed_out_backup_page(&cache, "kit-not-checked-signed-out");
        for copy in ["Recovery Kit", "Not checked", "Sign in required", "Sign in"] {
            assert!(page.contains(copy), "missing {:?}", copy);
        }
        // No line guesses at what the kit holds, and no accent action.
        for copy in [
            "No kit",
            "Partial",
            "Full",
            NO_KIT_PHRASE_LINE,
            VAULT_NOT_INCLUDED_LINE,
            "Create Recovery Kit…",
            "Update Recovery Kit…",
        ] {
            assert!(!page.contains(copy), "unexpected {:?}", copy);
        }

        // Signed in, with the first status check still running and nothing
        // recorded either way: not "No kit" yet.
        let cache = signed_in_cache();
        let mut kit = RecoveryKit::new();
        kit.status_loading = true;
        let page = backup_page(&cache, &kit, "kit-not-checked-checking");
        assert!(page.contains("Not checked") && page.contains("Checking…"));
        assert!(!page.contains("No kit") && !page.contains(NO_KIT_PHRASE_LINE));
        // The check answers that there is none.
        let page = backup_page(
            &cache,
            &kit_with(Some(status(false, false, None, None))),
            "kit-not-checked-answered",
        );
        assert!(page.contains("No kit") && page.contains(NO_KIT_PHRASE_LINE));
        assert!(!page.contains("Not checked"));
    }

    #[test]
    fn local_kit_file_action_shown_without_connect_status() {
        let label = CopyText::KitSaveFile.get();
        let file_id = iced::advanced::widget::Id::new(KIT_FILE_ID);

        // Signed out.
        let signed_out = signed_out_cache();
        let page = signed_out_backup_page(&signed_out, "kit-file-signed-out");
        assert!(page.contains(label));
        assert!(page.has_focus(file_id.clone()));

        // Signed in, unregistered.
        let mut unregistered = signed_in_cache();
        unregistered.current_cube_server_id = None;
        unregistered.connect_registered = false;
        let page = backup_page(&unregistered, &RecoveryKit::new(), "kit-file-unregistered");
        assert!(page.contains(label));
        assert!(page.has_focus(file_id.clone()));

        // Signed in, status unavailable (None).
        let signed_in = signed_in_cache();
        let page = backup_page(&signed_in, &RecoveryKit::new(), "kit-file-no-status");
        assert!(page.contains(label));
        assert!(page.has_focus(file_id.clone()));

        // Signed in, status stale.
        let mut stale_kit = kit_with(Some(status(true, true, None, None)));
        stale_kit.status_stale = true;
        let page = backup_page(&signed_in, &stale_kit, "kit-file-stale");
        assert!(page.contains(label));
        assert!(page.has_focus(file_id.clone()));

        // Disabled when imported wallet state is unknown.
        let mut imported_unknown = signed_out_cache();
        imported_unknown.has_imported_bitcoin = true;
        imported_unknown.current_descriptor_fingerprint = None;
        let page = signed_out_backup_page(&imported_unknown, "kit-file-imported-unknown");
        assert!(page.contains(label));
        assert!(!page.has_focus(file_id));
    }

    #[test]
    fn the_recovery_kit_row_is_above_advanced() {
        let cache = signed_in_cache();
        use crate::app::view::shared::landing::capture;
        let page = capture::inspect(
            "kit-row-order",
            recovery_overview(
                &cache,
                true,
                Some(&kit_with(Some(status(true, false, None, None)))),
                None,
            ),
            (1440, 900),
            "dark",
            coincube_ui::theme::Theme::dark(),
        );
        let top = |label: &str| {
            page.text
                .iter()
                .find(|(value, _)| value == label)
                .map(|(_, bounds)| bounds.y)
                .unwrap_or_else(|| panic!("no {:?} label", label))
        };
        assert!(top("Recovery Kit") < top("Advanced"));
        assert!(top("Advanced") < top("Recovery phrase"));
        assert!(top("Backup methods") < top("Recovery Kit"));
        // No "recommended" mark.
        assert!(!page.contains("ecommended"));
    }

    #[test]
    fn the_backup_page_has_at_most_one_accent_button() {
        use crate::app::view::shared::landing::capture;
        let near = |a: iced::Color, b: iced::Color| {
            (a.r - b.r).abs() < 0.05 && (a.g - b.g).abs() < 0.05 && (a.b - b.b).abs() < 0.05
        };
        // Every focusable control drawn on the accent fill.
        let accent_buttons =
            |cache: &cache::Cache, kit: &RecoveryKit, open: bool, theme: &theme::Theme| {
                let pixels = capture::render_pixels(
                    recovery_overview(cache, open, Some(kit), None),
                    (1100, 900),
                    theme,
                    None,
                );
                let accent = theme.colors.shell.accent;
                pixels
                    .focus
                    .iter()
                    .filter(|(_, bounds)| {
                        // Inside the left padding, clear of the label.
                        let x = (bounds.x + 5.0) as u32;
                        let y = (bounds.y + bounds.height / 2.0) as u32;
                        near(pixels.at(x, y), accent)
                    })
                    .map(|(id, _)| id.clone())
                    .collect::<Vec<_>>()
            };
        let kit_id = iced::advanced::widget::Id::new(KIT_PRIMARY_ID);
        for theme in [theme::Theme::dark(), theme::Theme::light()] {
            for open in [false, true] {
                assert_backup_accent_controls(&theme, open, &accent_buttons, &kit_id);
            }
        }
    }

    fn assert_backup_accent_controls(
        theme: &theme::Theme,
        open: bool,
        accent_buttons: &impl Fn(
            &cache::Cache,
            &RecoveryKit,
            bool,
            &theme::Theme,
        ) -> Vec<iced::advanced::widget::Id>,
        kit_id: &iced::advanced::widget::Id,
    ) {
        let no_kit = status(false, false, None, None);
        let seed_only = status(true, false, None, None);
        let full = status(true, true, None, None);
        for has_vault in [false, true] {
            let mut signed_in = signed_in_cache();
            signed_in.has_vault = has_vault;
            let mut signed_out = signed_out_cache();
            signed_out.has_vault = has_vault;
            let mut checking = RecoveryKit::new();
            checking.status_loading = true;
            // The kit's action is the accent one whenever it shows;
            // Advanced and its rows never take it.
            let kit_accent = [
                (kit_with(Some(no_kit.clone())), true),
                (kit_with(Some(seed_only.clone())), has_vault),
                (kit_with(Some(full.clone())), false),
                (kit_with(None), false),
                (checking, false),
            ];
            for (kit, kit_takes_accent) in &kit_accent {
                let drawn = accent_buttons(&signed_in, kit, open, theme);
                let expected = if *kit_takes_accent {
                    vec![kit_id.clone()]
                } else {
                    vec![]
                };
                assert_eq!(
                    drawn, expected,
                    "open {}, vault {}, status {:?}",
                    open, has_vault, kit.status
                );
            }
            // Signed out, the kit row offers Sign in, never accent.
            let drawn = accent_buttons(&signed_out, &RecoveryKit::new(), open, theme);
            assert!(drawn.is_empty(), "{:?}", drawn);
        }
    }

    #[test]
    fn the_kit_row_is_spanish() {
        use crate::app::view::shared::landing::capture;
        use coincube_ui::locale::{render_in, Language};
        let seed_file = file_record(None);
        let full_file = file_record(Some("saved"));
        for (has_vault, file, badge, line) in [
            (
                false,
                None,
                "Sin kit",
                "Si pierdes este dispositivo, necesitarías tu frase de recuperación para \
                 recuperar este Cube.",
            ),
            (
                true,
                None,
                "Sin kit",
                "Si pierdes este dispositivo, necesitarías tu frase de recuperación y el \
                 descriptor del Vault para recuperar este Cube.",
            ),
            (
                false,
                Some(&seed_file),
                "Parcial",
                "Solo la semilla maestra. Aún no hay Vault.",
            ),
            (
                true,
                Some(&seed_file),
                "Parcial",
                "Aún no incluye el Vault de este Cube.",
            ),
            (
                true,
                Some(&full_file),
                "Completo",
                "Semilla maestra y descriptor del Vault",
            ),
        ] {
            let mut cache = signed_out_cache();
            cache.has_vault = has_vault;
            cache.recovery_kit_file = file.cloned();
            let page = render_in(Language::Spanish, || {
                signed_out_backup_page(&cache, "kit-es")
            });
            page.assert_spanish("Settings › Cube › Backup & protection › Recovery Kit");
            for copy in ["Kit de recuperación", badge, line] {
                assert!(page.contains(copy), "missing {:?}", copy);
            }
        }
        // Not checked, signed out.
        let mut cache = signed_out_cache();
        cache.has_vault = true;
        cache.recovery_kit_password_backed_up = true;
        let page = render_in(Language::Spanish, || {
            signed_out_backup_page(&cache, "kit-not-checked-es")
        });
        page.assert_spanish("Recovery Kit not checked");
        assert!(page.contains("Sin comprobar"));

        // The two actions and the changed-Vault line, on a signed-in card.
        let drifted = DescriptorDrift {
            password: true,
            keychain: false,
        };
        for (st, drift, copy) in [
            (
                status(false, false, None, None),
                DescriptorDrift::default(),
                "Crear Kit de recuperación…",
            ),
            (
                status(true, false, None, None),
                DescriptorDrift::default(),
                "Actualizar Kit de recuperación…",
            ),
            (
                status(true, true, None, None),
                drifted,
                "El Vault de este Cube cambió después de guardar el kit.",
            ),
        ] {
            let card = render_in(Language::Spanish, || {
                let facts = facts_for(true, Some("live"), Some(&st), drift, &Default::default());
                capture::inspect(
                    "kit-action-es",
                    recovery_kit_card(
                        true,
                        Some(&st),
                        false,
                        false,
                        drift,
                        false,
                        kit_badge(facts),
                        ConnectCopyControl::Hidden,
                        ChainId::Bitcoin,
                        kit_row_head(&facts),
                    )
                    .0,
                    (1024, 768),
                    "dark",
                    theme::Theme::dark(),
                )
            });
            card.assert_spanish("Recovery Kit action");
            assert!(card.contains(copy), "missing {:?}", copy);
        }
    }
}

#[cfg(test)]
mod mark_row_tests {
    //! The Avatar row on Cube Settings › Display: the Cube's mark with
    //! Regenerate and Back (Cube avatars CD3).
    use super::*;
    use crate::app::cache::{CubeMarkAccess, CubeMarkChange};
    use crate::app::view::shared::landing::capture;
    use coincube_ui::locale::{render_in, Language};
    use iced::advanced::widget::Id;

    const OUTER: (u32, u32) = (1024, 768);
    const CUBE: &str = "9fb93534-081c-4253-b1e2-73a87984a8ab";

    fn cache(access: CubeMarkAccess, variation: u32) -> cache::Cache {
        cache::Cache {
            cube_mark_seed: coincube_ui::component::ring_mark::seed(CUBE, variation),
            cube_mark_variation: variation,
            cube_mark_access: access,
            ..cache::Cache::default()
        }
    }

    fn inspect(scenario: &str, cache: &cache::Cache) -> capture::Inspection {
        capture::inspect(
            scenario,
            avatar_row(cache),
            OUTER,
            "dark",
            theme::Theme::dark(),
        )
    }

    /// The `CubeMark` intents an activation of `id` emits, by pointer or by
    /// keyboard (Enter on the focused button). A disabled button takes no
    /// focus, so it can be neither tabbed to nor pressed: nothing.
    fn pressed(cache: &cache::Cache, id: &'static str, pointer: bool) -> Vec<CubeMarkIntent> {
        if !inspect("mark-row-press", cache).has_focus(Id::new(id)) {
            return Vec::new();
        }
        capture::activate(avatar_row(cache), Id::new(id), OUTER, pointer)
            .into_iter()
            .filter_map(|message| match message {
                Message::CubeMark(intent) => Some(intent),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn regenerate_and_back_are_focusable_and_answer_pointer_and_keyboard() {
        for access in [CubeMarkAccess::Local, CubeMarkAccess::Connect] {
            let cache = cache(access, 2);
            let shown = inspect("mark-row-owner", &cache);
            assert!(shown.has_focus(Id::new(MARK_REGENERATE_ID)), "{:?}", access);
            assert!(shown.has_focus(Id::new(MARK_BACK_ID)), "{:?}", access);
            assert!(shown.contains("Avatar"));
            assert!(shown.contains("Regenerate"));
            assert!(shown.contains("Back"));
            for pointer in [true, false] {
                assert_eq!(
                    pressed(&cache, MARK_REGENERATE_ID, pointer),
                    [CubeMarkIntent::Regenerate],
                    "{:?} pointer={}",
                    access,
                    pointer
                );
                assert_eq!(
                    pressed(&cache, MARK_BACK_ID, pointer),
                    [CubeMarkIntent::Back],
                    "{:?} pointer={}",
                    access,
                    pointer
                );
            }
        }
    }

    #[test]
    fn back_is_absent_at_zero() {
        let shown = inspect("mark-row-zero", &cache(CubeMarkAccess::Local, 0));
        assert!(shown.has_focus(Id::new(MARK_REGENERATE_ID)));
        assert!(!shown.has_focus(Id::new(MARK_BACK_ID)));
        assert!(!shown.contains("Back"));
    }

    #[test]
    fn regenerate_stops_at_the_highest_number_the_api_takes() {
        let cache = cache(
            CubeMarkAccess::Connect,
            crate::app::settings::MARK_VARIATION_MAX,
        );
        assert!(pressed(&cache, MARK_REGENERATE_ID, true).is_empty());
        assert_eq!(pressed(&cache, MARK_BACK_ID, false), [CubeMarkIntent::Back]);
    }

    #[test]
    fn another_accounts_cube_shows_the_mark_without_buttons() {
        let shown = inspect("mark-row-not-owner", &cache(CubeMarkAccess::NotOwner, 3));
        assert!(shown.contains("Avatar"));
        assert!(!shown.has_focus(Id::new(MARK_REGENERATE_ID)));
        assert!(!shown.has_focus(Id::new(MARK_BACK_ID)));
        assert!(!shown.contains("Regenerate"));
        assert!(!shown.contains("Back"));
    }

    #[test]
    fn a_registered_cube_signed_out_disables_both_and_asks_for_sign_in() {
        let cache = cache(CubeMarkAccess::SignedOut, 1);
        let shown = inspect("mark-row-signed-out", &cache);
        assert!(shown.contains(MARK_SIGN_IN_LINE));
        assert!(shown.contains("Regenerate"));
        assert!(shown.contains("Back"));
        for id in [MARK_REGENERATE_ID, MARK_BACK_ID] {
            for pointer in [true, false] {
                assert!(pressed(&cache, id, pointer).is_empty(), "{}", id);
            }
        }
        // A stale failure does not replace the reason the buttons are off.
        let failed = cube_mark_cache_failed(CubeMarkAccess::SignedOut);
        assert!(!inspect("mark-row-signed-out-failed", &failed).contains(MARK_FAILED_LINE));
    }

    fn cube_mark_cache_failed(access: CubeMarkAccess) -> cache::Cache {
        cache::Cache {
            cube_mark_change: CubeMarkChange::Failed { generation: 0 },
            ..cache(access, 1)
        }
    }

    #[test]
    fn a_failed_change_shows_one_line_and_leaves_the_buttons_usable() {
        let cache = cube_mark_cache_failed(CubeMarkAccess::Connect);
        let shown = inspect("mark-row-failed", &cache);
        assert!(shown.contains(MARK_FAILED_LINE));
        assert!(!shown.contains(MARK_SIGN_IN_LINE));
        assert_eq!(
            pressed(&cache, MARK_REGENERATE_ID, true),
            [CubeMarkIntent::Regenerate]
        );
    }

    #[test]
    fn both_buttons_wait_while_a_change_or_a_registration_is_in_flight() {
        let saving = cache::Cache {
            cube_mark_change: CubeMarkChange::Saving { generation: 0 },
            ..cache(CubeMarkAccess::Connect, 1)
        };
        let waiting = cache(CubeMarkAccess::Waiting, 1);
        for cache in [saving, waiting] {
            let shown = inspect("mark-row-busy", &cache);
            assert!(!shown.contains(MARK_SIGN_IN_LINE));
            assert!(!shown.contains(MARK_FAILED_LINE));
            for id in [MARK_REGENERATE_ID, MARK_BACK_ID] {
                assert!(pressed(&cache, id, true).is_empty(), "{}", id);
            }
        }
    }

    #[test]
    fn the_mark_row_is_spanish() {
        for cache in [
            cache(CubeMarkAccess::Local, 1),
            cache(CubeMarkAccess::SignedOut, 1),
            cube_mark_cache_failed(CubeMarkAccess::Connect),
        ] {
            let shown = render_in(Language::Spanish, || inspect("mark-row-es", &cache));
            shown.assert_spanish("Cube Settings › Display, Avatar row");
            assert!(shown.contains("Regenerar"));
            assert!(shown.contains("Volver"));
        }
        let signed_out = render_in(Language::Spanish, || {
            inspect(
                "mark-row-es-signed-out",
                &cache(CubeMarkAccess::SignedOut, 0),
            )
        });
        assert!(signed_out.contains("Inicia sesión en Connect para cambiar la marca de este Cube."));
        let unconfirmed = render_in(Language::Spanish, || {
            inspect(
                "mark-row-es-unconfirmed",
                &cache(CubeMarkAccess::Unconfirmed, 0),
            )
        });
        unconfirmed.assert_spanish("Cube Settings › Display, Avatar row unconfirmed");
        assert!(unconfirmed.contains("Connect aún no ha confirmado este Cube."));
        let failed = render_in(Language::Spanish, || {
            inspect(
                "mark-row-es-failed",
                &cube_mark_cache_failed(CubeMarkAccess::Local),
            )
        });
        assert!(failed.contains("No se pudo cambiar la marca. No se cambió nada."));
    }

    fn styled(access: CubeMarkAccess, style: CubeMarkStyle) -> cache::Cache {
        cache::Cache {
            cube_mark_style: style,
            ..cache(access, 2)
        }
    }

    fn inspect_style(
        scenario: &str,
        cache: &cache::Cache,
        theme_name: &str,
        theme: theme::Theme,
    ) -> capture::Inspection {
        capture::inspect(
            scenario,
            style_row(cache).expect("the owner has a Style row"),
            OUTER,
            theme_name,
            theme,
        )
    }

    /// The Style intents an activation of the tile for `style` emits, by
    /// pointer or by keyboard. A disabled tile takes no focus: nothing.
    fn pressed_style(
        cache: &cache::Cache,
        style: CubeMarkStyle,
        pointer: bool,
    ) -> Vec<CubeMarkIntent> {
        let id = MARK_STYLE_IDS[usize::from(style.as_u8())];
        let Some(row) = style_row(cache) else {
            return Vec::new();
        };
        if !capture::inspect("style-row-press", row, OUTER, "dark", theme::Theme::dark())
            .has_focus(Id::new(id))
        {
            return Vec::new();
        }
        capture::activate(style_row(cache).unwrap(), Id::new(id), OUTER, pointer)
            .into_iter()
            .filter_map(|message| match message {
                Message::CubeMark(intent) => Some(intent),
                _ => None,
            })
            .collect()
    }

    /// Three tiles named Rings, Crest and Grid, each focusable and answering
    /// pointer and keyboard with its style, in both themes.
    #[test]
    fn style_tiles_answer_pointer_and_keyboard_in_both_themes() {
        for access in [CubeMarkAccess::Local, CubeMarkAccess::Connect] {
            let cache = styled(access, CubeMarkStyle::Crest);
            for (name, theme) in [
                ("dark", theme::Theme::dark()),
                ("light", theme::Theme::light()),
            ] {
                let shown = inspect_style("style-row-owner", &cache, name, theme);
                assert!(shown.contains("Style"));
                for (style, id) in CubeMarkStyle::ALL.iter().zip(MARK_STYLE_IDS) {
                    assert!(shown.contains(style.name()), "{:?} {}", style, name);
                    assert!(shown.has_focus(Id::new(id)), "{:?} {}", style, name);
                }
            }
            for style in CubeMarkStyle::ALL {
                for pointer in [true, false] {
                    assert_eq!(
                        pressed_style(&cache, style, pointer),
                        [CubeMarkIntent::Style(style)],
                        "{:?} {:?} pointer={}",
                        access,
                        style,
                        pointer
                    );
                }
            }
        }
    }

    /// The tiles are disabled exactly when Regenerate is: signed out,
    /// unconfirmed, waiting, or while a change is in flight; another
    /// account's Cube has no Style row at all.
    #[test]
    fn style_tiles_follow_the_regenerate_rules() {
        let saving = cache::Cache {
            cube_mark_change: CubeMarkChange::Saving { generation: 0 },
            ..styled(CubeMarkAccess::Connect, CubeMarkStyle::Rings)
        };
        for cache in [
            styled(CubeMarkAccess::SignedOut, CubeMarkStyle::Grid),
            styled(CubeMarkAccess::Unconfirmed, CubeMarkStyle::Grid),
            styled(CubeMarkAccess::Waiting, CubeMarkStyle::Grid),
            saving,
        ] {
            let shown = inspect_style("style-row-off", &cache, "dark", theme::Theme::dark());
            for style in CubeMarkStyle::ALL {
                assert!(shown.contains(style.name()));
                assert!(pressed_style(&cache, style, true).is_empty(), "{:?}", style);
                assert!(
                    pressed_style(&cache, style, false).is_empty(),
                    "{:?}",
                    style
                );
            }
        }
        assert!(style_row(&styled(CubeMarkAccess::NotOwner, CubeMarkStyle::Crest)).is_none());
    }

    #[test]
    fn the_style_row_is_spanish() {
        let cache = styled(CubeMarkAccess::Local, CubeMarkStyle::Grid);
        let shown = render_in(Language::Spanish, || {
            inspect_style("style-row-es", &cache, "light", theme::Theme::light())
        });
        shown.assert_spanish("Cube Settings › Display, Style row");
        for word in ["Estilo", "Anillos", "Emblema", "Cuadrícula"] {
            assert!(shown.contains(word), "{}", word);
        }
    }
}
