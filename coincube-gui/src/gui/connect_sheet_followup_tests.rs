//! Route and compact-layout regressions from the PR #805 post-merge review.
use super::*;
use crate::app::{self, view};
use iced::futures::StreamExt;

fn launcher_gui(root: &CoincubeDirectory) -> GUI {
    let (mut home, startup) = home::Home::new_for_chain(root.clone(), None);
    drop(startup);
    // These focus-return cases exercise a mounted Launcher control after the
    // initial local Cube probe. Unchecked now renders only a neutral loader.
    drop(home.update(home::Message::Checked {
        for_chain: crate::chain::ChainId::Bitcoin,
        res: Ok(home::State::NoCube { create_cube: false }),
    }));
    // A fresh install's mandatory advisory modal owns focus until dismissed.
    // Connect is reachable only after that queue has been acknowledged.
    for _ in crate::hw_advisory::ADVISORIES {
        drop(home.update(home::Message::View(
            home::ViewMessage::DismissAdvisoryNotice,
        )));
    }
    let pane = pane::Pane::new_with_tab(tab::State::Home(home));
    let (panes, focus) = pane_grid::State::new(pane);
    GUI {
        panes,
        focus: Some(focus),
        config: Config::new(root.clone(), None),
        window_id: None,
        window_init: None,
        window_config: None,
        global_cache: GlobalCache::default(),
        theme_mode: Default::default(),
        system_theme: None,
        system_reduces_motion: None,
        settings: Default::default(),
        preferences: unresolved_test_preferences(),
        zoom: ZoomState::default(),
        worldview_sharing: worldview::Sharing::default(),
    }
}

fn sign_in_home(gui: &mut GUI, pane_id: pane_grid::Pane) {
    let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    home.connect_account.user = Some(crate::services::coincube::User {
        id: 7,
        email: "shell@example.invalid".into(),
        email_verified: Some(true),
        display_name: None,
    });
    home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Dashboard;
}

fn set_duress_gate(gui: &mut GUI, pane_id: pane_grid::Pane, entitled: bool, enabled: bool) {
    use crate::services::coincube::{
        BillingCycle, ConnectPlan, FeaturesResponse, PlanEntitlements, PlanStatus, PlanTier,
    };
    let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    home.connect_account.plan = Some(ConnectPlan {
        plan: if entitled {
            PlanTier::Pro
        } else {
            PlanTier::Free
        },
        status: PlanStatus::Active,
        renewal_at: None,
        entitlements: PlanEntitlements {
            duress: entitled,
            ..PlanEntitlements::default()
        },
        billing_cycle: Some(BillingCycle::Monthly),
        plan_provenance: None,
        pending_plan: None,
        pending_plan_at: None,
        pending_billing_cycle: None,
        payment_method: None,
        auto_renew: None,
        next_charge_at: None,
        next_charge_amount: None,
        grace_ends_at: None,
    });
    home.connect_account.features = Some(FeaturesResponse {
        plans: Vec::new(),
        pricing_schema_version: None,
        purchasing_enabled: None,
        marketplace_enabled: None,
        buy_sell_enabled: None,
        p2p_enabled: None,
        duress_enabled: Some(enabled),
        bitcoin_blake2b_enabled: None,
        card_payments_enabled: None,
        ai_access_enabled: None,
    });
}

fn set_synthetic_duress_dialogs(gui: &mut GUI, pane_id: pane_grid::Pane, submitting: bool) {
    let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    home.connect_account.duress_enroll = Some(app::state::connect::DuressEnrollState {
        step: app::state::connect::DuressEnrollStep::SetDuressPin,
        decoy_candidates: Vec::new(),
        decoy_cube_id: None,
        decoy_pin: String::new(),
        scrub_real_vaults_on_decoy: false,
        duress_pin: "test-pin".into(),
        duress_pin_confirm: "test-pin".into(),
        all_clear: "test-all-clear".into(),
        delay: crate::services::duress::enroll::DuressDelay::default(),
        memorized: false,
        submitting,
        error: None,
        pending_code: Some("test-code".into()),
    });
    home.connect_account.duress_disable = Some(app::state::connect::DuressDisableState {
        pin: "test-regular-pin".into(),
        ..Default::default()
    });
}

fn assert_duress_dialogs_scrubbed(gui: &GUI, pane_id: pane_grid::Pane) {
    let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    assert!(home.connect_account.duress_enroll.is_none());
    assert!(!home.connect_account.duress_enroll_abandoned);
    assert!(home.connect_account.duress_disable.is_none());
}

fn deliver_enroll_failure(gui: &mut GUI, pane_id: pane_grid::Pane, tab_id: usize) {
    let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    let generation = home.connect_account.session_generation();
    drop(gui.update(Message::Pane(
        pane_id,
        pane::Message::tab(
            tab_id,
            tab::Message::Launch(home::Message::View(home::ViewMessage::ConnectAccount(
                view::ConnectAccountMessage::Duress(view::DuressMessage::EnrollResult(
                    Err("synthetic server rejection".into()),
                    generation,
                )),
            ))),
        ),
    )));
}

fn deliver_preflight_failure(gui: &mut GUI, pane_id: pane_grid::Pane, tab_id: usize) {
    let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    let generation = home.connect_account.session_generation();
    drop(gui.update(Message::Pane(
        pane_id,
        pane::Message::tab(
            tab_id,
            tab::Message::Launch(home::Message::View(home::ViewMessage::ConnectAccount(
                view::ConnectAccountMessage::Duress(view::DuressMessage::EnrollPreflightDone(
                    Err("synthetic PIN collision".into()),
                    generation,
                )),
            ))),
        ),
    )));
}

#[test]
fn abandoned_preflight_failure_scrubs_after_section_switch_or_close() {
    with_runtime("connect-duress-preflight-exit", |path, _runtime| {
        for close in [false, true] {
            let root = CoincubeDirectory::new(path.to_path_buf());
            let mut gui = launcher_gui(&root);
            let pane_id = gui.focus.unwrap();
            let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
            sign_in_home(&mut gui, pane_id);
            set_duress_gate(&mut gui, pane_id, true, true);
            launcher_connect_entry(&mut gui, pane_id, tab_id);
            drop(gui.update(Message::SettingsSheet(
                settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
            )));
            set_synthetic_duress_dialogs(&mut gui, pane_id, true);

            drop(gui.update(Message::SettingsSheet(if close {
                settings_sheet::Message::Close
            } else {
                settings_sheet::Message::SelectSection(settings_sheet::Section::Account)
            })));
            let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
                unreachable!()
            };
            assert!(home.connect_account.duress_enroll_abandoned);
            deliver_preflight_failure(&mut gui, pane_id, tab_id);
            assert_duress_dialogs_scrubbed(&gui, pane_id);
            assert_eq!(gui.settings.sheet.is_none(), close);
        }
    });
}

#[test]
fn legacy_duress_route_and_sheet_selection_respect_gate() {
    with_runtime("connect-duress-route", |path, _runtime| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        sign_in_home(&mut gui, pane_id);
        set_duress_gate(&mut gui, pane_id, true, true);

        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                    crate::app::menu::ConnectSubMenu::Duress,
                ))),
            ),
        )));
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Duress);
        assert_focus_target_mounted(
            &gui,
            iced::advanced::widget::Id::new(settings_sheet::Section::Duress.action_id()),
        );
        let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
            unreachable!()
        };
        assert_eq!(
            home.connect_account.active_sub,
            crate::app::menu::ConnectSubMenu::Duress
        );

        let (generation, revoked) = {
            let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state
            else {
                unreachable!()
            };
            let mut revoked = home.connect_account.features.clone().unwrap();
            revoked.duress_enabled = Some(false);
            (home.connect_account.session_generation(), revoked)
        };
        set_synthetic_duress_dialogs(&mut gui, pane_id, false);
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::FeaturesLoaded(
                    Some(revoked),
                    generation,
                )),
            ))),
        );
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Account);
        let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
            unreachable!()
        };
        assert_eq!(
            home.connect_account.active_sub,
            crate::app::menu::ConnectSubMenu::Overview
        );
        assert_duress_dialogs_scrubbed(&gui, pane_id);

        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
        )));
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Account);
        set_duress_gate(&mut gui, pane_id, false, true);
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
        )));
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Account);
        drop(gui.update(Message::SettingsSheet(settings_sheet::Message::Close)));
        assert!(gui.settings.sheet.is_none());

        // A stale legacy route cannot expose Duress during login, even with
        // an old in-memory entitlement and feature payload.
        let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state else {
            unreachable!()
        };
        home.connect_account.step = app::state::connect::ConnectFlowStep::Login {
            email: String::new(),
            loading: false,
        };
        set_duress_gate(&mut gui, pane_id, true, true);
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                    crate::app::menu::ConnectSubMenu::Duress,
                ))),
            ),
        )));
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Account);
    });
}

#[test]
fn leaving_duress_section_scrubs_pending_dialogs() {
    with_runtime("connect-duress-section-exit", |path, _runtime| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        sign_in_home(&mut gui, pane_id);
        set_duress_gate(&mut gui, pane_id, true, true);
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
        )));
        set_synthetic_duress_dialogs(&mut gui, pane_id, false);

        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Contacts),
        )));
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Contacts);
        assert_duress_dialogs_scrubbed(&gui, pane_id);

        // Switching to another Settings area also scrubs pending Duress dialogs.
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
        )));
        set_synthetic_duress_dialogs(&mut gui, pane_id, false);
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::SelectArea(
                settings_sheet::Area::ThisDevice,
            ))),
        );
        assert_eq!(
            gui.settings.sheet.as_ref().unwrap().area,
            settings_sheet::Area::ThisDevice
        );
        assert_duress_dialogs_scrubbed(&gui, pane_id);

        // An enroll request already submitted to Connect retains the wizard
        // until its result arrives; the independent disable dialog still clears.
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::SelectArea(
                settings_sheet::Area::Connect,
            ))),
        );
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
        )));
        set_synthetic_duress_dialogs(&mut gui, pane_id, true);
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Account),
        )));
        let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
            unreachable!()
        };
        assert!(
            home.connect_account
                .duress_enroll
                .as_ref()
                .unwrap()
                .submitting
        );
        assert!(home.connect_account.duress_disable.is_none());
        assert!(home.connect_account.duress_enroll_abandoned);
        deliver_enroll_failure(&mut gui, pane_id, tab_id);
        assert_duress_dialogs_scrubbed(&gui, pane_id);
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Account);
    });
}

#[test]
fn closing_duress_sheet_scrubs_pending_dialogs() {
    with_runtime("connect-duress-close", |path, _runtime| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        sign_in_home(&mut gui, pane_id);
        set_duress_gate(&mut gui, pane_id, true, true);
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
        )));
        set_synthetic_duress_dialogs(&mut gui, pane_id, false);

        drop(gui.update(Message::SettingsSheet(settings_sheet::Message::Close)));
        assert!(gui.settings.sheet.is_none());
        assert_duress_dialogs_scrubbed(&gui, pane_id);

        launcher_connect_entry(&mut gui, pane_id, tab_id);
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
        )));
        set_synthetic_duress_dialogs(&mut gui, pane_id, true);
        drop(gui.update(Message::SettingsSheet(settings_sheet::Message::Close)));
        let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state else {
            unreachable!()
        };
        assert!(home.connect_account.duress_enroll_abandoned);
        deliver_enroll_failure(&mut gui, pane_id, tab_id);
        assert!(gui.settings.sheet.is_none());
        assert_duress_dialogs_scrubbed(&gui, pane_id);
    });
}

fn launcher_connect_entry(gui: &mut GUI, pane_id: pane_grid::Pane, tab_id: usize) {
    drop(gui.update(Message::Pane(
        pane_id,
        pane::Message::tab(
            tab_id,
            tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                crate::app::menu::ConnectSubMenu::Overview,
            ))),
        ),
    )));
}

fn home_section(gui: &GUI, pane_id: pane_grid::Pane) -> String {
    match &gui.panes.get(pane_id).unwrap().tabs[0].state {
        tab::State::Home(home) => {
            if home.showing_create_journey() {
                "CreateJourney".into()
            } else {
                "Cubes".into()
            }
        }
        _ => "not Home".into(),
    }
}

/// Mount the actual post-Close GUI tree and prove that the recorded control
/// accepts whole-tree focus. A queued focus task alone cannot establish that.
fn assert_focus_target_mounted(gui: &GUI, id: iced::advanced::widget::Id) {
    use iced::advanced::widget::operation::Focusable;
    use iced::advanced::widget::operation::{self, focusable, Operation, Outcome};
    use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
    use iced::Rectangle;
    for bytes in [
        coincube_ui::font::REGULAR_BYTES,
        coincube_ui::font::MEDIUM_BYTES,
        coincube_ui::font::BOLD_BYTES,
        coincube_ui::font::BOOTSTRAP_ICONS_BYTE,
    ] {
        iced::advanced::graphics::text::font_system()
            .write()
            .unwrap()
            .load_font(std::borrow::Cow::Borrowed(bytes));
    }
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        iced::Pixels(14.0),
        Some("tiny-skia"),
    ))
    .expect("software renderer");
    let mut element = gui.view();
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 768.0)),
    );
    #[derive(Default)]
    struct FocusIds(Vec<iced::advanced::widget::Id>);
    impl Operation for FocusIds {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }
        fn focusable(
            &mut self,
            id: Option<&iced::advanced::widget::Id>,
            _: Rectangle,
            _: &mut dyn Focusable,
        ) {
            if let Some(id) = id {
                self.0.push(id.clone());
            }
        }
    }
    let mut ids = FocusIds::default();
    element
        .as_widget_mut()
        .operate(&mut tree, Layout::new(&node), &renderer, &mut ids);
    assert!(
        ids.0.contains(&id),
        "return ID {id:?} absent from mounted tree: {:?}",
        ids.0
    );
    // `focus` has a unit result, so run it before `find_focused`.
    let mut focus: Box<dyn Operation<()>> = Box::new(focusable::focus(id.clone()));
    loop {
        element.as_widget_mut().operate(
            &mut tree,
            Layout::new(&node),
            &renderer,
            &mut operation::black_box(focus.as_mut()),
        );
        match focus.finish() {
            Outcome::Chain(next) => focus = next,
            Outcome::None | Outcome::Some(()) => break,
        }
    }
    let mut find: Box<dyn Operation<iced::advanced::widget::Id>> =
        Box::new(focusable::find_focused());
    let found = loop {
        element.as_widget_mut().operate(
            &mut tree,
            Layout::new(&node),
            &renderer,
            &mut operation::black_box(find.as_mut()),
        );
        match find.finish() {
            Outcome::None => break None,
            Outcome::Some(value) => break Some(value),
            Outcome::Chain(next) => find = next,
        }
    };
    assert_eq!(found, Some(id));
}

fn with_runtime(
    name: &str,
    body: impl FnOnce(&std::path::Path, &tokio::runtime::Runtime) + Send + 'static,
) {
    let name = name.to_owned();
    std::thread::Builder::new()
        .name(name.clone())
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let _guard = app::session::test_guard();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _enter = runtime.enter();
            let path = std::env::temp_dir().join(format!("{}-{}", name, uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&path).unwrap();
            body(&path, &runtime);
            std::fs::remove_dir_all(&path).ok();
        })
        .unwrap()
        .join()
        .unwrap();
}

/// P1: an in-sheet "Plan & billing" CTA must not navigate the retained
/// Launcher behind the sheet (PR body: "preserve its background").
#[test]
fn probe_p1_launcher_open_plan_billing_keeps_background() {
    with_runtime("pr805-p1", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        sign_in_home(&mut gui, pane_id);
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        assert!(gui.settings.sheet.is_some());
        let before = home_section(&gui, pane_id);
        assert_eq!(before, "Cubes", "origin tab must start on the Launcher");
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::OpenPlanBilling),
            ))),
        );
        assert_eq!(
            gui.settings
                .sheet
                .as_ref()
                .map(|sheet| (sheet.area, sheet.section)),
            Some((
                settings_sheet::Area::Connect,
                settings_sheet::Section::PlanBilling,
            )),
            "OpenPlanBilling must navigate Settings › Connect to Plan & billing"
        );
        assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, tab_id);
        let after = home_section(&gui, pane_id);
        assert_eq!(
            after, "Cubes",
            "Launcher background changed after OpenPlanBilling (was {before}, now {after})"
        );
        drop(gui.update(Message::SettingsSheet(settings_sheet::Message::Close)));
        assert!(gui.settings.sheet.is_none());
        assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, tab_id);
        let closed = home_section(&gui, pane_id);
        assert_eq!(
            closed, "Cubes",
            "Launcher background changed after Close (was {before}, now {closed})"
        );
    });
}

/// P1b: same for the renewal banner CTA.
#[test]
fn probe_p1b_launcher_renew_current_plan_keeps_background() {
    with_runtime("pr805-p1b", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        sign_in_home(&mut gui, pane_id);
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        assert!(gui.settings.sheet.is_some());
        let before = home_section(&gui, pane_id);
        assert_eq!(before, "Cubes", "origin tab must start on the Launcher");
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::RenewCurrentPlan),
            ))),
        );
        assert_eq!(
            gui.settings
                .sheet
                .as_ref()
                .map(|sheet| (sheet.area, sheet.section)),
            Some((
                settings_sheet::Area::Connect,
                settings_sheet::Section::PlanBilling,
            )),
            "RenewCurrentPlan must navigate Settings › Connect to Plan & billing"
        );
        assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, tab_id);
        let after = home_section(&gui, pane_id);
        assert_eq!(
            after, "Cubes",
            "Launcher background changed after RenewCurrentPlan (was {before}, now {after})"
        );
        drop(gui.update(Message::SettingsSheet(settings_sheet::Message::Close)));
        assert!(gui.settings.sheet.is_none());
        assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, tab_id);
        let closed = home_section(&gui, pane_id);
        assert_eq!(
            closed, "Cubes",
            "Launcher background changed after Close (was {before}, now {closed})"
        );
    });
}

/// P2: opening from the Launcher's Connect entry must record that control so
/// Close/Escape can restore focus to it, as the Preferences sheet does.
#[test]
fn probe_p2_launcher_entry_records_focus_origin() {
    with_runtime("pr805-p2", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        sign_in_home(&mut gui, pane_id);
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        let focus = gui.settings.sheet.as_ref().unwrap().origin.focus.clone();
        println!("P2 origin.focus={focus:?}");
        assert_eq!(
            focus,
            Some(iced::advanced::widget::Id::new(
                "tenshu.launcher.catalog:control:connect"
            )),
            "wrong no-Cube Launcher return target"
        );
        let close = gui.update(Message::KeyPressed(Key::Escape));
        assert!(close.units() > 0, "Escape restored no focus");
        assert_focus_target_mounted(&gui, focus.expect("recorded return target"));
    });
}

#[test]
fn no_cube_signed_out_launcher_close_focuses_mounted_sign_in() {
    with_runtime("connect-no-cube-focus", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Login {
                email: String::new(),
                loading: false,
            };
        }
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        let focus = gui.settings.sheet.as_ref().unwrap().origin.focus.clone();
        assert_eq!(
            focus,
            Some(iced::advanced::widget::Id::new(
                "tenshu.launcher.catalog:control:connect"
            ))
        );
        assert!(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Close))
                .units()
                > 0
        );
        assert_focus_target_mounted(&gui, focus.unwrap());
    });
}

#[test]
fn launcher_auth_changes_return_focus_to_mounted_control() {
    with_runtime("connect-launcher-auth-focus", |path, _| {
        for catalog in [false, true] {
            for signed_in_at_open in [false, true] {
                for escape in [false, true] {
                    assert_launcher_auth_focus_case(path, catalog, signed_in_at_open, escape);
                }
            }
        }
    });
}

#[test]
fn cube_auth_changes_return_focus_to_mounted_control() {
    with_runtime("connect-cube-auth-focus", |path, _| {
        for signed_in_at_open in [false, true] {
            for escape in [false, true] {
                assert_cube_auth_focus_case(path, signed_in_at_open, escape);
            }
        }
    });
}

fn assert_launcher_auth_focus_case(
    path: &std::path::Path,
    catalog: bool,
    signed_in_at_open: bool,
    escape: bool,
) {
    let root = CoincubeDirectory::new(path.to_path_buf());
    let mut gui = launcher_gui(&root);
    let pane_id = gui.focus.unwrap();
    let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
    let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    if catalog {
        drop(home.update(home::Message::Checked {
            for_chain: crate::chain::ChainId::Bitcoin,
            res: Ok(home::State::Cubes {
                cubes: Vec::new(),
                create_cube: false,
                source: crate::chain::ChainId::Bitcoin,
            }),
        }));
    }
    if !signed_in_at_open {
        home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Login {
            email: String::new(),
            loading: false,
        };
    }
    if signed_in_at_open {
        sign_in_home(&mut gui, pane_id);
    }
    launcher_connect_entry(&mut gui, pane_id, tab_id);
    let origin = gui.settings.sheet.as_ref().unwrap().origin.clone();
    let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    if signed_in_at_open {
        home.connect_account.user = None;
        home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Login {
            email: String::new(),
            loading: false,
        };
    } else {
        sign_in_home(&mut gui, pane_id);
    }
    let expected = match &gui.panes.get(pane_id).unwrap().tabs[0].state {
        tab::State::Home(home) => home.connect_sheet_origin_id(),
        _ => unreachable!(),
    };
    assert_eq!(gui.connect_return_focus(&origin), Some(expected.clone()));
    close_connect_sheet_and_assert_focus(&mut gui, escape, expected);
}

fn single_cube_gui(path: &std::path::Path, app: app::App) -> (GUI, pane_grid::Pane) {
    let (panes, pane_id) = pane_grid::State::new(pane::Pane::new_with_tab(tab::State::App(app)));
    let gui = GUI {
        panes,
        focus: Some(pane_id),
        config: Config::new(CoincubeDirectory::new(path.to_path_buf()), None),
        window_id: None,
        window_init: None,
        window_config: None,
        global_cache: GlobalCache::default(),
        theme_mode: Default::default(),
        system_theme: None,
        system_reduces_motion: None,
        settings: Default::default(),
        preferences: unresolved_test_preferences(),
        zoom: ZoomState::default(),
        worldview_sharing: worldview::Sharing::default(),
    };
    (gui, pane_id)
}

fn assert_cube_auth_focus_case(path: &std::path::Path, signed_in_at_open: bool, escape: bool) {
    let (mut app, _) = app::shell_tests::bitcoin_app(path);
    if signed_in_at_open {
        app::shell_tests::signed_in_connect_for_shell(&mut app);
        app.cache_mut().sidebar_connect_signed_in = true;
    }
    let (mut gui, pane_id) = single_cube_gui(path, app);
    let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
    drop(gui.update(Message::Pane(
        pane_id,
        pane::Message::tab(
            tab_id,
            tab::Message::Run(AppMessage::View(view::Message::OpenConnectSignIn)),
        ),
    )));
    let origin = gui.settings.sheet.as_ref().unwrap().origin.clone();
    let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state else {
        unreachable!()
    };
    let account = app.connect_sheet_account_mut();
    if signed_in_at_open {
        account.user = None;
        account.step = crate::app::state::connect::ConnectFlowStep::Login {
            email: String::new(),
            loading: false,
        };
    } else {
        account.user = Some(crate::services::coincube::User {
            id: 7,
            email: "shell@example.invalid".into(),
            email_verified: Some(true),
            display_name: None,
        });
        account.step = crate::app::state::connect::ConnectFlowStep::Dashboard;
    }
    app.cache_mut().connect_authenticated = !signed_in_at_open;
    app.cache_mut().sidebar_connect_signed_in = !signed_in_at_open;
    // One Connect control in every state: focus returns to it.
    let expected = iced::advanced::widget::Id::new(crate::app::view::nav::shell::CONNECTION_ID);
    assert_eq!(origin.focus, Some(expected.clone()));
    assert_eq!(gui.connect_return_focus(&origin), Some(expected.clone()));
    close_connect_sheet_and_assert_focus(&mut gui, escape, expected);
}

fn close_connect_sheet_and_assert_focus(
    gui: &mut GUI,
    escape: bool,
    expected: iced::advanced::widget::Id,
) {
    let task = if escape {
        gui.update(Message::KeyPressed(Key::Escape))
    } else {
        gui.update(Message::SettingsSheet(settings_sheet::Message::Close))
    };
    assert!(task.units() > 0);
    assert!(gui.settings.sheet.is_none());
    assert_focus_target_mounted(gui, expected);
}

#[test]
fn launcher_sheet_sign_out_invalidates_sibling_cube_session() {
    with_runtime("connect-sheet-global-sign-out", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let (app, _) = app::shell_tests::bitcoin_app(path);
        let (mut home, startup) = home::Home::new_for_chain(root, None);
        drop(startup);
        for _ in crate::hw_advisory::ADVISORIES {
            drop(home.update(home::Message::View(
                home::ViewMessage::DismissAdvisoryNotice,
            )));
        }
        home.connect_account.user = Some(crate::services::coincube::User {
            id: 7,
            email: "shell@example.invalid".into(),
            email_verified: Some(true),
            display_name: None,
        });
        home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Dashboard;
        let mut gui = GUI::reviewer_app_home_gui(app, home);
        let pane_id = gui.focus.unwrap();
        gui.panes.get_mut(pane_id).unwrap().focused_tab = 1;
        launcher_connect_entry(&mut gui, pane_id, 2);
        assert_eq!(gui.settings.sheet.as_ref().unwrap().origin.tab_id, 2);
        let before_epoch = match &gui.panes.get(pane_id).unwrap().tabs[1].state {
            tab::State::Home(home) => home.connect_account.auth_epoch(),
            _ => unreachable!(),
        };
        let before_generation =
            gui.panes.get(pane_id).unwrap().tabs[0].reviewer_fork_session_generation();

        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::LogOut),
            ))),
        );

        let after_epoch = match &gui.panes.get(pane_id).unwrap().tabs[1].state {
            tab::State::Home(home) => home.connect_account.auth_epoch(),
            _ => unreachable!(),
        };
        let after_generation =
            gui.panes.get(pane_id).unwrap().tabs[0].reviewer_fork_session_generation();
        assert!(
            after_epoch > before_epoch,
            "originating Home did not invalidate auth"
        );
        assert!(
            after_generation > before_generation,
            "sibling Cube did not invalidate its session"
        );
    });
}

/// P3: signed out, the Launcher's "Sign In" entry opens the inline sign-in
/// flow inside Settings › Connect › Account.
#[test]
fn probe_p3_launcher_signed_out_entry_opens_sign_in() {
    with_runtime("pr805-p3", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Login {
                email: String::new(),
                loading: false,
            };
        }
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        let sheet = gui.settings.sheet.as_ref().expect("Settings › Connect");
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Account);
        assert!(sheet.connect.auth_open);
    });
}

async fn outputs_within(task: Task<Message>) -> Vec<Message> {
    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
            Ok(Some(iced_runtime::Action::Output(message))) => out.push(message),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    out
}

/// P4: a signed-out Cube's top-bar "Sign in" should overlay that Cube and
/// Close should return to it (P-Overview chip -> P-Connect-InCube).
#[test]
fn probe_p4_signed_out_cube_chip_overlays_cube() {
    with_runtime("pr805-p4", |path, runtime| {
        let (app, _) = app::shell_tests::bitcoin_app(path);
        assert!(!app.can_restore_connect_session());
        let (mut gui, pane_id) = single_cube_gui(path, app);
        let cube_tab = gui.panes.get(pane_id).unwrap().tabs[0].id;
        drop(gui.view());
        let queue = vec![Message::Pane(
            pane_id,
            pane::Message::tab(
                cube_tab,
                tab::Message::Run(AppMessage::View(view::Message::OpenConnectSignIn)),
            ),
        )];
        let seen = drive_p4_sign_in_navigation(&mut gui, runtime, queue);
        let pane = gui.panes.get(pane_id).unwrap();
        let focused = &pane.tabs[pane.focused_tab];
        let focused_kind = match &focused.state {
            tab::State::Home(_) => "Home",
            tab::State::App(_) => "App",
            _ => "other",
        };
        let origin = gui.settings.sheet.as_ref().map(|sheet| {
            (
                sheet.origin.tab_id,
                sheet.origin.source,
                sheet.area,
                sheet.section,
            )
        });
        println!("P4 route={seen:#?}");
        println!(
            "P4 cube_tab={cube_tab} tabs={} focused={} ({focused_kind}) sheet={origin:?}",
            pane.tabs.len(),
            focused.id
        );
        assert_eq!(
            origin.map(|(tab_id, _, area, _)| (tab_id, area)),
            Some((cube_tab, settings_sheet::Area::Connect)),
            "sheet did not overlay the Cube on Settings › Connect"
        );
        assert_eq!(focused_kind, "App");
        drop(gui.update(Message::SettingsSheet(settings_sheet::Message::Close)));
        assert!(gui.settings.sheet.is_none());
        assert_eq!(gui.panes.get(pane_id).unwrap().tabs[0].id, cube_tab);
    });
}

fn drive_p4_sign_in_navigation(
    gui: &mut GUI,
    runtime: &tokio::runtime::Runtime,
    mut queue: Vec<Message>,
) -> Vec<String> {
    let mut seen = Vec::new();
    for _ in 0..4 {
        let mut next = Vec::new();
        for message in queue.drain(..) {
            let navigation = match &message {
                Message::Pane(_, pane::Message::View(_)) => true,
                Message::Pane(_, pane::Message::Tab(_, inner))
                    if matches!(inner.as_ref(), tab::Message::AppAsync(..))
                        && format!("{:?}", inner).contains("OpenConnectSignIn") =>
                {
                    true
                }
                Message::Pane(_, pane::Message::Tab(_, inner)) => matches!(
                    inner.as_ref(),
                    tab::Message::Run(AppMessage::View(view::Message::OpenConnectSignIn))
                        | tab::Message::Launch(home::Message::View(
                            home::ViewMessage::OpenConnect(_) | home::ViewMessage::FocusLauncher
                        ))
                ),
                _ => false,
            };
            if !navigation {
                seen.push(format!(
                    "skipped: {}",
                    format!("{:?}", message)
                        .chars()
                        .take(160)
                        .collect::<String>()
                ));
                continue;
            }
            seen.push(format!("{message:?}").chars().take(160).collect::<String>());
            let task = gui.update(message);
            next.extend(runtime.block_on(outputs_within(task)));
        }
        queue = next;
    }
    seen
}

#[test]
fn view_plans_sheet_returns_focus_to_cube_settings() {
    with_runtime("connect-view-plans-focus", |path, _| {
        let (app, _) = app::shell_tests::bitcoin_app(path);
        let (mut gui, pane_id) = single_cube_gui(path, app);
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        for id in [
            crate::app::view::settings::general::RECOVERY_ALERTS_VIEW_PLANS_ID,
            crate::app::view::settings::general::ESCROW_VIEW_PLANS_ID,
        ] {
            drop(gui.update(Message::Pane(
                pane_id,
                pane::Message::tab(
                    tab_id,
                    tab::Message::Run(AppMessage::View(view::Message::OpenPlanBillingFrom(id))),
                ),
            )));
            let sheet = gui.settings.sheet.as_ref().expect("Cube plans sheet");
            assert_eq!(sheet.area, settings_sheet::Area::Connect);
            assert_eq!(sheet.section, settings_sheet::Section::PlanBilling);
            assert_eq!(sheet.origin.tab_id, tab_id);
            assert_eq!(
                sheet.origin.focus,
                Some(iced::advanced::widget::Id::new(id))
            );
            assert!(gui.update(Message::KeyPressed(Key::Escape)).units() > 0);
            assert!(gui.settings.sheet.is_none());
        }
    });
}

fn capture(gui: &GUI, name: &str) {
    use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
    for bytes in [
        coincube_ui::font::REGULAR_BYTES,
        coincube_ui::font::MEDIUM_BYTES,
        coincube_ui::font::BOLD_BYTES,
        coincube_ui::font::BOOTSTRAP_ICONS_BYTE,
    ] {
        iced::advanced::graphics::text::font_system()
            .write()
            .unwrap()
            .load_font(std::borrow::Cow::Borrowed(bytes));
    }
    let mut renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        iced::Pixels(14.0),
        Some("tiny-skia"),
    ))
    .expect("software renderer");
    let theme = gui.theme();
    let size = iced::Size::new(1024.0, 768.0);
    let mut element = gui.view();
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(iced::Size::ZERO, size),
    );
    let viewport = iced::Rectangle::with_size(size);
    element.as_widget_mut().update(
        &mut tree,
        &iced::Event::Window(iced::window::Event::RedrawRequested(Instant::now())),
        Layout::new(&node),
        iced::mouse::Cursor::Unavailable,
        &renderer,
        &mut iced::advanced::clipboard::Null,
        &mut iced::advanced::Shell::new(&mut Vec::new()),
        &viewport,
    );
    element.as_widget().draw(
        &tree,
        &mut renderer,
        &theme,
        &iced::advanced::renderer::Style {
            text_color: theme.colors.text.primary,
        },
        Layout::new(&node),
        iced::mouse::Cursor::Unavailable,
        &viewport,
    );
    let pixels = renderer.screenshot(
        iced::Size::new(1024, 768),
        1.0,
        theme.colors.general.background,
    );
    let directory = std::path::PathBuf::from(
        std::env::var_os("CONNECT_SHEET_CAPTURE_DIR").expect("capture directory set"),
    );
    std::fs::create_dir_all(&directory).unwrap();
    image::save_buffer(
        directory.join(format!("{}.png", name)),
        &pixels,
        1024,
        768,
        image::ColorType::Rgba8,
    )
    .expect("save capture");
}

/// P5: composed 1024×768 captures of the mounted sheet for visual review.
#[test]
fn probe_p5_capture_compact_composed_sheet() {
    if std::env::var_os("CONNECT_SHEET_CAPTURE_DIR").is_none() {
        return;
    }
    with_runtime("pr805-p5", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());

        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.step = crate::app::state::connect::ConnectFlowStep::Login {
                email: String::new(),
                loading: false,
            };
        }
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        capture(&gui, "launcher-signed-out-entry");
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::OpenAuthentication {
                    create_account: false,
                },
            ))),
        );
        capture(&gui, "launcher-sign-in-page");

        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        capture(&gui, "launcher-before-sheet");
        sign_in_home(&mut gui, pane_id);
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        capture(&gui, "launcher-signed-in-account");
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::PlanBilling),
        )));
        capture(&gui, "launcher-signed-in-plan");
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::OpenPlanBilling),
            ))),
        );
        capture(&gui, "launcher-after-plan-cta");
        drop(gui.update(Message::SettingsSheet(settings_sheet::Message::Close)));
        capture(&gui, "launcher-after-plan-cta-close");

        let (mut app, _) = app::shell_tests::bitcoin_app(path);
        app::shell_tests::signed_in_connect_for_shell(&mut app);
        let (panes, pane_id) =
            pane_grid::State::new(pane::Pane::new_with_tab(tab::State::App(app)));
        let mut gui = GUI {
            panes,
            focus: Some(pane_id),
            config: Config::new(root.clone(), None),
            window_id: None,
            window_init: None,
            window_config: None,
            global_cache: GlobalCache::default(),
            theme_mode: Default::default(),
            system_theme: None,
            system_reduces_motion: None,
            settings: Default::default(),
            preferences: unresolved_test_preferences(),
            zoom: ZoomState::default(),
            worldview_sharing: worldview::Sharing::default(),
        };
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        capture(&gui, "cube-before-sheet");
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Run(AppMessage::View(view::Message::OpenConnectSignIn)),
            ),
        )));
        capture(&gui, "cube-signed-in-account");
    });
}

/// Opening Settings from Home's unavailable-network screen records that
/// button's focusable ID so closing returns focus to it, and falls back to the
/// Launcher's settings control if the screen changes behind the sheet.
#[test]
fn probe_network_unavailable_preferences_focus_origin_and_replacement() {
    with_runtime("pr361-net-unavail-prefs-focus", |path, runtime| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        // Put the Home tab on Bitcoin Blake2b while unavailable so it mounts
        // `network_unavailable_view`.
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.set_network_for_test(crate::chain::ChainId::BitcoinBlake2b);
        }
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::OpenSettings(tab::PreferencesSource::Home),
            ),
        )));
        let sheet = gui
            .settings
            .sheet
            .as_ref()
            .expect("Settings sheet must open from unavailable-network screen");
        let expected_unavail =
            iced::advanced::widget::Id::new(home::NETWORK_UNAVAILABLE_PREFERENCES_ID);
        assert_eq!(sheet.origin.focus, Some(expected_unavail.clone()));
        assert_eq!(
            gui.connect_return_focus(&sheet.origin),
            Some(expected_unavail.clone())
        );

        // Close without changing network availability: verify the close
        // handler itself emits widget ops that focus the mounted button.
        let close_task = gui.update(Message::SettingsSheet(settings_sheet::Message::Close));
        let (_, ops) = runtime.block_on(outputs_and_widget_ops_within(close_task));
        assert!(gui.settings.sheet.is_none());
        assert_widget_ops_focus_target(&gui, ops, expected_unavail.clone());

        // Reopen from unavailable-network, then replace the background screen
        // with the Launcher (simulating enabling the chain / returning to
        // Bitcoin before closing): return focus resolves to the mounted
        // Launcher settings button.
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::OpenSettings(tab::PreferencesSource::Home),
            ),
        )));
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.set_network_for_test(crate::chain::ChainId::Bitcoin);
        }
        let expected_launcher =
            iced::advanced::widget::Id::new("tenshu.launcher.catalog:control:settings");
        let return_target = gui.connect_return_focus(&gui.settings.sheet.as_ref().unwrap().origin);
        assert_eq!(return_target, Some(expected_launcher.clone()));
        let close_task = gui.update(Message::SettingsSheet(settings_sheet::Message::Close));
        let (_, ops) = runtime.block_on(outputs_and_widget_ops_within(close_task));
        assert!(gui.settings.sheet.is_none());
        assert_widget_ops_focus_target(&gui, ops, expected_launcher);
    });
}

/// Opening Settings from the Create Cube network menu (Developer mode off)
/// records `"tenshu.create:app-preferences"` and returns focus there when
/// Developer mode stays off, or falls back to `"tenshu.create:close"` once
/// enabling Developer mode removes that menu button.
#[test]
fn probe_create_network_menu_preferences_focus_origin_and_replacement() {
    with_runtime("pr361-create-menu-prefs-focus", |path, runtime| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let receipt = GlobalSettings::load_or_initialize_preferences(&root);
        gui.preferences = PreferencesOwner::new(GlobalSettings::path(&root), &receipt);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

        // Open Create Cube and expand its header network menu with Developer mode off.
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::ShowCreateCube(true))),
            ),
        )));
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::CreateNetworkMenu(
                    true,
                ))),
            ),
        )));
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::OpenSettings(tab::PreferencesSource::Home),
            ),
        )));

        let expected_menu_settings =
            iced::advanced::widget::Id::new(home::CREATE_NETWORK_MENU_SETTINGS_ID);
        let sheet = gui
            .settings
            .sheet
            .as_ref()
            .expect("Settings sheet must open from Create Cube network menu");
        assert_eq!(sheet.origin.focus, Some(expected_menu_settings.clone()));

        // Closing without enabling Developer mode returns focus to the mounted
        // network-menu Settings button.
        let close_task = gui.update(Message::SettingsSheet(settings_sheet::Message::Close));
        let (_, ops) = runtime.block_on(outputs_and_widget_ops_within(close_task));
        assert!(gui.settings.sheet.is_none());
        assert_widget_ops_focus_target(&gui, ops, expected_menu_settings.clone());

        // Reopen from the same button, then enable Developer mode in Settings:
        // the menu button unmounts, so closing falls back to Create's close button.
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::OpenSettings(tab::PreferencesSource::Home),
            ),
        )));
        assert_eq!(
            gui.settings.sheet.as_ref().unwrap().origin.focus,
            Some(expected_menu_settings)
        );
        let pref_task = gui.update(Message::SettingsSheet(settings_sheet::Message::ThisDevice(
            crate::app::view::preferences::Message::Change(
                crate::app::settings::preferences::PreferenceChange::DeveloperMode(true),
            ),
        )));
        let (pref_msgs, _) = runtime.block_on(outputs_and_widget_ops_within(pref_task));
        for msg in pref_msgs {
            drop(gui.update(msg));
        }
        let expected_create_close = iced::advanced::widget::Id::new("tenshu.create:close");
        let close_task = gui.update(Message::SettingsSheet(settings_sheet::Message::Close));
        let (_, ops) = runtime.block_on(outputs_and_widget_ops_within(close_task));
        assert!(gui.settings.sheet.is_none());
        assert_widget_ops_focus_target(&gui, ops, expected_create_close);
    });
}

/// Opening Connect from a Bitcoin Blake2b Launcher and signing out switches
/// the background screen to `network_unavailable_view`; closing the sheet must
/// focus the mounted unavailable-network Settings button rather than the
/// unmounted Launcher Connect control.
#[test]
fn probe_blake2b_connect_sign_out_focus_falls_back_to_network_unavailable() {
    with_runtime("pr361-blake2b-signout-focus", |path, runtime| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;

        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            let mut client = crate::services::coincube::CoincubeClient::new();
            client.set_token("synthetic-btcb2-token");
            home.connect_account.install_admitted_client(client);
            home.connect_account.bitcoin_blake2b_opt_in = true;
            home.connect_account.step = app::state::connect::ConnectFlowStep::Dashboard;
            home.connect_account.user = Some(crate::services::coincube::User {
                id: 7,
                email: "founder@example.test".into(),
                email_verified: Some(true),
                display_name: None,
            });
            home.connect_account.features = Some(
                serde_json::from_value(serde_json::json!({
                    "plans": [],
                    "bitcoinBlake2bEnabled": true
                }))
                .unwrap(),
            );
            home.set_network_for_test(crate::chain::ChainId::BitcoinBlake2b);
            assert!(
                home.catalog_visible_for_test(),
                "signed-in enabled Blake2b must show the Launcher catalog"
            );
        }

        launcher_connect_entry(&mut gui, pane_id, tab_id);
        let launcher_connect =
            iced::advanced::widget::Id::new("tenshu.launcher.catalog:control:connect");
        assert_eq!(
            gui.settings.sheet.as_ref().unwrap().origin.focus,
            Some(launcher_connect)
        );

        // Sign out while the sheet is open: Blake2b becomes unavailable behind
        // the sheet and Home mounts `network_unavailable_view`.
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.user = None;
            home.connect_account.features = None;
            home.connect_account.step = app::state::connect::ConnectFlowStep::Login {
                email: String::new(),
                loading: false,
            };
        }

        let expected_unavail =
            iced::advanced::widget::Id::new(home::NETWORK_UNAVAILABLE_PREFERENCES_ID);
        let close_task = gui.update(Message::SettingsSheet(settings_sheet::Message::Close));
        let (_, ops) = runtime.block_on(outputs_and_widget_ops_within(close_task));
        assert!(gui.settings.sheet.is_none());
        assert_widget_ops_focus_target(&gui, ops, expected_unavail);
    });
}

/// Apply widget operations returned by a GUI update (such as `close_settings_sheet`)
/// to the mounted post-close GUI tree and assert that `expected` receives focus
/// from those operations — without focusing it from the test.
fn assert_widget_ops_focus_target(
    gui: &GUI,
    ops: Vec<Box<dyn iced::advanced::widget::Operation<()>>>,
    expected: iced::advanced::widget::Id,
) {
    use iced::advanced::widget::operation::{self, focusable, Operation, Outcome};
    use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout};
    assert!(
        !ops.is_empty(),
        "close handler must emit a widget focus operation for {:?}",
        expected
    );
    for bytes in [
        coincube_ui::font::REGULAR_BYTES,
        coincube_ui::font::MEDIUM_BYTES,
        coincube_ui::font::BOLD_BYTES,
        coincube_ui::font::BOOTSTRAP_ICONS_BYTE,
    ] {
        iced::advanced::graphics::text::font_system()
            .write()
            .unwrap()
            .load_font(std::borrow::Cow::Borrowed(bytes));
    }
    let renderer = iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        iced::Pixels(14.0),
        Some("tiny-skia"),
    ))
    .expect("software renderer");
    let mut element = gui.view();
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 768.0)),
    );
    for mut op in ops {
        loop {
            element.as_widget_mut().operate(
                &mut tree,
                Layout::new(&node),
                &renderer,
                &mut operation::black_box(op.as_mut()),
            );
            match op.finish() {
                Outcome::Chain(next) => op = next,
                Outcome::None | Outcome::Some(()) => break,
            }
        }
    }
    let mut find: Box<dyn Operation<iced::advanced::widget::Id>> =
        Box::new(focusable::find_focused());
    let found = loop {
        element.as_widget_mut().operate(
            &mut tree,
            Layout::new(&node),
            &renderer,
            &mut operation::black_box(find.as_mut()),
        );
        match find.finish() {
            Outcome::None => break None,
            Outcome::Some(value) => break Some(value),
            Outcome::Chain(next) => find = next,
        }
    };
    assert_eq!(
        found,
        Some(expected),
        "close handler widget operations must focus the mounted Launcher Connect control"
    );
}

async fn outputs_and_widget_ops_within(
    task: Task<Message>,
) -> (
    Vec<Message>,
    Vec<Box<dyn iced::advanced::widget::Operation<()>>>,
) {
    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return (Vec::new(), Vec::new());
    };
    let mut messages = Vec::new();
    let mut ops = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
            Ok(Some(iced_runtime::Action::Output(message))) => messages.push(message),
            Ok(Some(iced_runtime::Action::Widget(op))) => ops.push(op),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    (messages, ops)
}

/// Selecting a remote Bitcoin row in Settings › Connect › Recovery services
/// closes Settings and leaves any underlying Restore or Create journey so the
/// Cube catalog is revealed; refusal results stay inside Settings with the
/// error visible.
#[test]
fn probe_remote_recovery_service_selection_closes_connect_and_leaves_restore() {
    use crate::app::state::connect::account::{RecoveryServiceTarget, RecoveryServicesState};
    use crate::services::coincube::CubeResponse;

    with_runtime("pr361-remote-recovery-closes-connect", |path, runtime| {
        let mock_cubes_json = r#"[{"id":193,"uuid":"remote-bitcoin-cube","name":"Remote Cube","network":"mainnet","status":"active","hasRecoveryKit":true,"connectFeaturesDisabled":false}]"#.to_string();
        let mock = home::MockConnectServer::start(mock_cubes_json);
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.install_admitted_client(mock.client());
        }
        sign_in_home(&mut gui, pane_id);

        let target = RecoveryServiceTarget {
            cube_id: 193,
            network: "mainnet".to_string(),
        };
        let row = CubeResponse {
            id: 193,
            uuid: "remote-bitcoin-cube".to_string(),
            name: "Remote Cube".to_string(),
            network: "mainnet".to_string(),
            lightning_address: None,
            status: "active".to_string(),
            has_recovery_kit: true,
            has_vault: None,
            spark_stable_balance: None,
            encryption_pubkey: None,
            members: Vec::new(),
            pending_invites: Vec::new(),
            vault: None,
            connect_features_disabled: false,
            mark_variation: None,
            mark_style: None,
            mark_version: None,
        };

        // Enter the Restore hub first, then open Settings › Connect › Recovery services over it.
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::ShowRestoreHub)),
            ),
        )));
        if let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
            assert!(home.showing_create_journey());
        }

        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                    app::menu::ConnectSubMenu::Overview,
                ))),
            ),
        )));
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::RecoveryServices),
        )));
        assert!(gui.settings.sheet.is_some());
        // Model Recovery services rows finishing their load.
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.recovery_services =
                RecoveryServicesState::Ready(vec![row.clone().into()]);
        }

        // Start a Recovery Services selection through Settings › Connect › Recovery services.
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::OpenRecoveryService(
                    target.clone(),
                )),
            ))),
        );
        let (session_generation, request) = match &gui.panes.get(pane_id).unwrap().tabs[0].state {
            tab::State::Home(home) => (
                home.connect_account.session_generation(),
                home.recovery_open_request_for_test(),
            ),
            _ => unreachable!(),
        };
        assert!(
            request > 0,
            "OpenRecoveryService through Settings › Connect › Recovery services must start a request"
        );

        // 1. A refusal (remote Bitcoin Blake2b) keeps Settings open with error.
        let refusal_task = gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::RecoveryServiceResolved {
                    target: target.clone(),
                    session_generation,
                    user_id: 7,
                    request,
                    result: Ok(home::RecoveryServiceDestination::remote_for_test(
                        crate::chain::ChainId::BitcoinBlake2b,
                        193,
                        "remote-bitcoin-cube",
                    )),
                }),
            ),
        ));
        let refusal_outputs = runtime.block_on(outputs_within(refusal_task));
        for msg in refusal_outputs {
            drop(gui.update(msg));
        }
        assert!(
            gui.settings.sheet.is_some(),
            "refusal must keep the Settings sheet open"
        );
        if let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
            assert!(home.connect_account.error.is_some());
            assert!(home.showing_create_journey());
        }

        // Re-arm Recovery Services selection for the successful remote resolution
        // (the refusal consumed the prior request token).
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::OpenRecoveryService(
                    target.clone(),
                )),
            ))),
        );
        let request = match &gui.panes.get(pane_id).unwrap().tabs[0].state {
            tab::State::Home(home) => home.recovery_open_request_for_test(),
            _ => unreachable!(),
        };

        // 2. Resolving Remote(Bitcoin) closes Settings, exits Restore, reveals
        // the Cube catalog on Bitcoin, and its returned focus operation focuses
        // the mounted Launcher Connect control instead of the unmounted restore close ID.
        let restore_origin = gui.settings.sheet.as_ref().unwrap().origin.clone();
        assert_eq!(
            restore_origin.focus,
            Some(iced::advanced::widget::Id::new("tenshu.restore:close"))
        );
        let resolve_task = gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::RecoveryServiceResolved {
                    target: target.clone(),
                    session_generation,
                    user_id: 7,
                    request,
                    result: Ok(home::RecoveryServiceDestination::remote_for_test(
                        crate::chain::ChainId::Bitcoin,
                        193,
                        "remote-bitcoin-cube",
                    )),
                }),
            ),
        ));
        let (resolve_outputs, mut resolve_ops) =
            runtime.block_on(outputs_and_widget_ops_within(resolve_task));
        for msg in resolve_outputs {
            let (_, mut ops) = runtime.block_on(outputs_and_widget_ops_within(gui.update(msg)));
            resolve_ops.append(&mut ops);
        }
        assert!(
            gui.settings.sheet.is_none(),
            "Remote(Bitcoin) Recovery Services selection must close Settings sheet"
        );
        let expected_launcher_connect =
            iced::advanced::widget::Id::new("tenshu.launcher.catalog:control:connect");
        assert_eq!(
            gui.connect_return_focus(&restore_origin),
            Some(expected_launcher_connect.clone()),
            "return focus after leaving Restore must resolve to the Launcher Connect control"
        );
        assert_widget_ops_focus_target(&gui, resolve_ops, expected_launcher_connect.clone());
        if let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[0].state {
            assert!(
                !home.showing_create_journey(),
                "Remote(Bitcoin) Recovery Services selection must leave Restore journey"
            );
            assert!(home.connect_account.error.is_none());
        } else {
            panic!("expected Home tab");
        }

        // 3. Same flow when Settings › Connect was opened over the Create Cube form
        // (`tenshu.create:close` origin): Remote(Bitcoin) exits Create, closes
        // Settings, and its returned focus operation focuses the mounted Launcher control.
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::ShowCreateCube(true))),
            ),
        )));
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::View(home::ViewMessage::OpenConnect(
                    app::menu::ConnectSubMenu::Overview,
                ))),
            ),
        )));
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::RecoveryServices),
        )));
        let create_origin = gui.settings.sheet.as_ref().unwrap().origin.clone();
        assert_eq!(
            create_origin.focus,
            Some(iced::advanced::widget::Id::new("tenshu.create:close"))
        );
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.recovery_services = RecoveryServicesState::Ready(vec![row.into()]);
        }
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::OpenRecoveryService(
                    target.clone(),
                )),
            ))),
        );
        let (create_gen, create_req) = match &gui.panes.get(pane_id).unwrap().tabs[0].state {
            tab::State::Home(home) => (
                home.connect_account.session_generation(),
                home.recovery_open_request_for_test(),
            ),
            _ => unreachable!(),
        };
        assert!(create_req > request);
        let create_resolve = gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Launch(home::Message::RecoveryServiceResolved {
                    target,
                    session_generation: create_gen,
                    user_id: 7,
                    request: create_req,
                    result: Ok(home::RecoveryServiceDestination::remote_for_test(
                        crate::chain::ChainId::Bitcoin,
                        193,
                        "remote-bitcoin-cube",
                    )),
                }),
            ),
        ));
        let (create_outputs, mut create_ops) =
            runtime.block_on(outputs_and_widget_ops_within(create_resolve));
        for msg in create_outputs {
            let (_, mut ops) = runtime.block_on(outputs_and_widget_ops_within(gui.update(msg)));
            create_ops.append(&mut ops);
        }
        assert!(gui.settings.sheet.is_none());
        assert_eq!(
            gui.connect_return_focus(&create_origin),
            Some(expected_launcher_connect.clone())
        );
        assert_widget_ops_focus_target(&gui, create_ops, expected_launcher_connect);
    });
}

#[test]
fn inline_auth_register_back_and_otp_back_to_email_keep_auth_open() {
    with_runtime("connect-inline-auth-transitions", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.step = app::state::connect::ConnectFlowStep::Login {
                email: String::new(),
                loading: false,
            };
        }
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::OpenAuthentication {
                    create_account: true,
                },
            ))),
        );
        assert!(gui.settings.sheet.as_ref().unwrap().connect.auth_open);
        // "Already have an account? Sign in" from Register emits LogOut and
        // must stay in the inline sign-in form rather than dropping back to the prompt.
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::LogOut),
            ))),
        );
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Account);
        assert!(
            sheet.connect.auth_open,
            "Register -> LogOut must remain in inline auth"
        );

        // OTP -> switch section (clears auth_open) -> back to Account -> BackToEmail
        // must restore auth_open so the user lands on the email form.
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.step = app::state::connect::ConnectFlowStep::OtpVerification {
                email: "alex@example.test".into(),
                otp: String::new(),
                sending: false,
                is_signup: false,
                cooldown: 0,
            };
        }
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Contacts),
        )));
        assert!(!gui.settings.sheet.as_ref().unwrap().connect.auth_open);
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Account),
        )));
        drop(
            gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                ConnectSheetMessage::Account(view::ConnectAccountMessage::BackToEmail),
            ))),
        );
        let sheet = gui.settings.sheet.as_ref().unwrap();
        assert_eq!(sheet.section, settings_sheet::Section::Account);
        assert!(
            sheet.connect.auth_open,
            "BackToEmail from OTP must reopen inline auth on Account"
        );
    });
}

#[test]
fn launcher_signed_out_by_notice_is_not_bypassed_by_launcher_entry() {
    with_runtime("connect-signed-out-by-notice", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.step = app::state::connect::ConnectFlowStep::Login {
                email: String::new(),
                loading: false,
            };
            home.connect_account.signed_out_by = Some(app::SignedOutBy::ComputerRemoved);
        }
        launcher_connect_entry(&mut gui, pane_id, tab_id);
        let sheet = gui.settings.sheet.as_ref().expect("Settings › Connect");
        assert_eq!(sheet.area, settings_sheet::Area::Connect);
        assert_eq!(sheet.section, settings_sheet::Section::Account);
        assert!(
            !sheet.connect.auth_open,
            "signed_out_by notice and Not now action must remain visible"
        );
    });
}

#[test]
fn sibling_logout_reconciles_open_duress_section_in_same_turn() {
    with_runtime("connect-sibling-logout-duress", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let (mut app, _) = app::shell_tests::bitcoin_app(path);
        app::shell_tests::signed_in_connect_for_shell(&mut app);
        let (mut home, startup) = home::Home::new_for_chain(root, None);
        drop(startup);
        for _ in crate::hw_advisory::ADVISORIES {
            drop(home.update(home::Message::View(
                home::ViewMessage::DismissAdvisoryNotice,
            )));
        }
        home.connect_account.user = Some(crate::services::coincube::User {
            id: 7,
            email: "shell@example.invalid".into(),
            email_verified: Some(true),
            display_name: None,
        });
        home.connect_account.step = app::state::connect::ConnectFlowStep::Dashboard;
        let mut gui = GUI::reviewer_app_home_gui(app, home);
        let pane_id = gui.focus.unwrap();
        gui.panes.get_mut(pane_id).unwrap().focused_tab = 1;
        // Enable Duress gate on the focused Home tab (tab index 1, tab_id 2).
        {
            use crate::services::coincube::{
                BillingCycle, ConnectPlan, FeaturesResponse, PlanEntitlements, PlanStatus, PlanTier,
            };
            let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[1].state
            else {
                unreachable!()
            };
            home.connect_account.plan = Some(ConnectPlan {
                plan: PlanTier::Pro,
                status: PlanStatus::Active,
                renewal_at: None,
                entitlements: PlanEntitlements {
                    duress: true,
                    ..PlanEntitlements::default()
                },
                billing_cycle: Some(BillingCycle::Monthly),
                plan_provenance: None,
                pending_plan: None,
                pending_plan_at: None,
                pending_billing_cycle: None,
                payment_method: None,
                auto_renew: None,
                next_charge_at: None,
                next_charge_amount: None,
                grace_ends_at: None,
            });
            home.connect_account.features = Some(FeaturesResponse {
                plans: Vec::new(),
                pricing_schema_version: None,
                purchasing_enabled: None,
                marketplace_enabled: None,
                buy_sell_enabled: None,
                p2p_enabled: None,
                duress_enabled: Some(true),
                bitcoin_blake2b_enabled: None,
                card_payments_enabled: None,
                ai_access_enabled: None,
            });
        }
        launcher_connect_entry(&mut gui, pane_id, 2);
        drop(gui.update(Message::SettingsSheet(
            settings_sheet::Message::SelectSection(settings_sheet::Section::Duress),
        )));
        assert_eq!(
            gui.settings.sheet.as_ref().unwrap().section,
            settings_sheet::Section::Duress
        );
        // Put a synthetic Duress disable dialog on the focused Home tab.
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[1].state {
            home.connect_account.duress_disable = Some(app::state::connect::DuressDisableState {
                pin: "test-regular-pin".into(),
                ..Default::default()
            });
        }

        // Now dispatch LogOut from the sibling Cube tab (tab_id 1).
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                1,
                tab::Message::Run(AppMessage::View(view::Message::ConnectAccount(
                    view::ConnectAccountMessage::LogOut,
                ))),
            ),
        )));

        let sheet = gui.settings.sheet.as_ref().expect("Settings stays mounted");
        assert_eq!(
            sheet.section,
            settings_sheet::Section::Account,
            "sibling LogOut must immediately drop Duress section to Account"
        );
        let tab::State::Home(home) = &gui.panes.get(pane_id).unwrap().tabs[1].state else {
            unreachable!()
        };
        assert_eq!(
            home.connect_account.active_sub,
            crate::app::menu::ConnectSubMenu::Overview
        );
        assert!(home.connect_account.duress_disable.is_none());
    });
}

#[test]
fn cube_inactive_stream_hides_live_updates_status_in_settings() {
    with_runtime("connect-cube-inactive-stream", |path, _| {
        let (mut app, _) = app::shell_tests::bitcoin_app(path);
        app::shell_tests::signed_in_connect_for_shell(&mut app);
        app.cache_mut().connect_stream_status = app::ConnectionStatus::Inactive;
        let (mut gui, pane_id) = single_cube_gui(path, app);
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        drop(gui.update(Message::Pane(
            pane_id,
            pane::Message::tab(
                tab_id,
                tab::Message::Run(AppMessage::View(view::Message::OpenConnectSignIn)),
            ),
        )));
        let origin = gui.settings.sheet.as_ref().unwrap().origin.clone();
        assert_eq!(
            gui.connect_live_updates_status(&origin),
            None,
            "Inactive stream on a Cube must not be forwarded as Connecting…"
        );

        if let tab::State::App(app) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            app.cache_mut().connect_stream_status = app::ConnectionStatus::Connected;
        }
        assert_eq!(
            gui.connect_live_updates_status(&origin),
            Some(app::ConnectionStatus::Connected),
            "Active stream on a Cube should still forward its status"
        );
    });
}

#[test]
fn reselecting_account_keeps_inline_sign_in_and_register_open() {
    with_runtime("connect-account-reselect-auth", |path, _| {
        let root = CoincubeDirectory::new(path.to_path_buf());
        let mut gui = launcher_gui(&root);
        let pane_id = gui.focus.unwrap();
        let tab_id = gui.panes.get(pane_id).unwrap().tabs[0].id;
        if let tab::State::Home(home) = &mut gui.panes.get_mut(pane_id).unwrap().tabs[0].state {
            home.connect_account.step = app::state::connect::ConnectFlowStep::Login {
                email: "alex@example.test".into(),
                loading: false,
            };
        }
        launcher_connect_entry(&mut gui, pane_id, tab_id);

        for create_account in [false, true] {
            drop(
                gui.update(Message::SettingsSheet(settings_sheet::Message::Connect(
                    ConnectSheetMessage::OpenAuthentication { create_account },
                ))),
            );
            assert!(gui.settings.sheet.as_ref().unwrap().connect.auth_open);

            drop(gui.update(Message::SettingsSheet(
                settings_sheet::Message::SelectSection(settings_sheet::Section::Account),
            )));
            let sheet = gui.settings.sheet.as_ref().unwrap();
            assert_eq!(sheet.section, settings_sheet::Section::Account);
            assert!(
                sheet.connect.auth_open,
                "clicking Account in Settings menu must not abort inline auth (create_account={})",
                create_account
            );
        }
    });
}
