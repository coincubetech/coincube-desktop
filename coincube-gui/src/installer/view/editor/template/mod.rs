use coincube_ui::locale::copy as localized_copy;
pub mod custom;
pub mod diagram;
pub mod inheritance;
pub mod multisig_security_wallet;

use iced::{alignment, widget::Space, Alignment, Length};

use coincube_ui::{
    component::{
        button,
        text::{p1_regular, p2_regular, Text},
    },
    theme,
    widget::{action::Action, *},
};

use self::diagram::{policy_timeline, PolicyRow};
use crate::installer::context::DescriptorTemplate;
use crate::installer::{
    descriptor::{Key, Path, PathKind},
    message::{DefineDescriptor, DefineKey, DefinePath, Message},
    view::{layout, layout_with_actions, FOOTER_BUTTON_WIDTH},
};

use super::{defined_key, path, undefined_key};

/// Enables each empty recovery slot once all preceding and prerequisite keys are set.
fn fixed_recovery_path<'a>(
    path_index: usize,
    recovery_path: &'a Path,
    color: iced::Color,
    title: &'static str,
    key_label: &'static str,
    prerequisite_keys: &[Option<Key>],
) -> Element<'a, Message> {
    path(
        color,
        Some(title.to_string()),
        recovery_path.sequence,
        recovery_path.warning,
        recovery_path.threshold,
        recovery_path
            .keys
            .iter()
            .enumerate()
            .map(|(index, key)| {
                if let Some(key) = key {
                    defined_key(&key.name, color, key_label.to_string(), true)
                } else {
                    undefined_key(
                        color,
                        key_label,
                        !(prerequisite_keys.iter().any(|key| key.is_none())
                            || recovery_path.keys[..index].iter().any(|key| key.is_none())),
                        true,
                    )
                }
                .map(move |msg| DefinePath::Key(index, msg))
            })
            .collect(),
        true,
    )
    .map(move |msg| {
        Message::DefineDescriptor(match msg {
            DefinePath::Key(index, DefineKey::Edit) => {
                DefineDescriptor::KeysEdit(PathKind::Recovery, vec![(path_index, index)])
            }
            other => DefineDescriptor::Path(path_index, other),
        })
    })
}

/// Shared controls for configured policies; custom policies omit Customize.
fn template_actions(valid: bool, allow_customization: bool) -> Element<'static, Message> {
    let mut actions = Row::new().spacing(12).align_y(Alignment::Center).push(
        button::secondary(None, localized_copy("Clear All"))
            .width(Length::Shrink)
            .on_press(Message::DefineDescriptor(DefineDescriptor::Reset)),
    );
    if allow_customization {
        actions = actions.push(
            button::secondary(None, localized_copy("Customize"))
                .width(Length::Shrink)
                .on_press(Message::DefineDescriptor(DefineDescriptor::ChangeTemplate(
                    DescriptorTemplate::Custom,
                ))),
        );
    }
    actions
        .push(
            button::primary(None, localized_copy("Continue"))
                .width(FOOTER_BUTTON_WIDTH)
                .on_press_maybe(valid.then_some(Message::Next)),
        )
        .into()
}

/// Selecting a policy advances to its introduction in the existing installer
/// step. Keep the card action on that real selection message.
fn template_card(
    id: &'static str,
    ui_instance: u64,
    title: &'static str,
    description: &'static str,
    template: DescriptorTemplate,
) -> Element<'static, Message> {
    Action::new(
        format!("tenshu.installer.vault.template.{}.{}", ui_instance, id),
        Column::new()
            .align_x(Alignment::Start)
            .spacing(4)
            .push(p1_regular(localized_copy(title)).bold())
            .push(p2_regular(localized_copy(description)).style(theme::text::secondary))
            .width(Length::Fill),
        Message::FocusAction,
    )
    .padding([14, 18])
    .width(Length::Fill)
    .style(theme::button::secondary)
    .on_press(Message::SelectDescriptorTemplate(template))
    .into()
}

pub fn choose_descriptor_template(
    progress: (usize, usize),
    ui_instance: u64,
) -> Element<'static, Message> {
    layout(
        progress,
        "Choose a Vault policy",
        Column::new()
            .align_x(Alignment::Center)
            .spacing(10)
            .push(
                p2_regular(localized_copy("Choose how your Vault can be spent now and recovered after inactivity. Select a policy to see its keys and recovery timing."))
                    .style(theme::text::secondary)
                    .width(Length::Fill)
                    .align_x(alignment::Horizontal::Center),
            )
            .push(Space::new().height(Length::Fixed(6.0)))
            .push(template_card(
                "simple",
                ui_instance,
                "Simple inheritance",
                "Your key spends now; your heir's key can recover after inactivity. 2 keys.",
                DescriptorTemplate::SimpleInheritance,
            ))
            .push(template_card(
                "expanding",
                ui_instance,
                "Expanding multisig",
                "Both primary keys spend now; a third key joins either one for recovery later. 3 keys.",
                DescriptorTemplate::MultisigSecurity,
            ))
            .push(template_card(
                "multisig-inheritance",
                ui_instance,
                "2-of-3 multisig with inheritance",
                "Any two primary keys spend now; an heir's key can recover later. 4 keys.",
                DescriptorTemplate::TwoOfThreeInheritance,
            ))
            .push(template_card(
                "multisig-two-heir",
                ui_instance,
                "2-of-3 multisig with 2-of-3 inheritance",
                "Any two primary keys spend now; any two of three heir keys can recover later. 6 keys.",
                DescriptorTemplate::TwoOfThreeTwoHeirInheritance,
            ))
            .push(template_card(
                "multisig-backup",
                ui_instance,
                "Multisig with inheritance & backup recovery",
                "2-of-3 primary spending, inheritance, and a later backup path. 7 keys.",
                DescriptorTemplate::MultisigInheritanceRecovery,
            ))
            .push(template_card(
                "expanding-backup",
                ui_instance,
                "Expanding multisig with inheritance & backup recovery",
                "Primary keys also join the inheritance path; a later backup path remains. 7 keys.",
                DescriptorTemplate::ExpandingMultisigInheritanceRecovery,
            ))
            .push(template_card(
                "custom",
                ui_instance,
                "Build your own",
                "Define your primary and recovery spending policies.",
                DescriptorTemplate::Custom,
            )),
        true,
        Some(Message::Previous),
    )
}

/// Shared introduction composition. The selected policy is identified by its
/// heading after the chooser's existing select-and-advance action.
#[allow(clippy::too_many_arguments)]
pub(super) fn template_introduction(
    progress: (usize, usize),
    ui_instance: u64,
    show_keychain_tip: bool,
    title: &'static str,
    keys_needed: &'static str,
    policy_explanation: &'static str,
    tip: &'static str,
    rows: Vec<PolicyRow<'static>>,
) -> Element<'static, Message> {
    layout_with_actions(
        progress,
        title,
        Column::new()
            .spacing(20)
            // What the policy needs and does reads as the title's lead.
            .push(
                Column::new()
                    .spacing(6)
                    .push(p1_regular(localized_copy(keys_needed)))
                    .push(
                        p2_regular(localized_copy(policy_explanation))
                            .style(theme::text::secondary),
                    ),
            )
            .push(policy_timeline(rows))
            .push(
                Column::new()
                    .spacing(6)
                    .push(p2_regular(localized_copy(tip)).style(theme::text::secondary))
                    .push(show_keychain_tip.then(|| {
                        p2_regular(localized_copy(
                            "A family member or friend can contribute a Mobile key remotely.",
                        ))
                        .style(theme::text::secondary)
                    })),
            ),
        true,
        Some(Message::Previous),
        button::primary_action(
            format!("tenshu.installer.vault.intro.{}.next", ui_instance),
            None,
            localized_copy("Next"),
            Message::FocusAction,
        )
        .width(FOOTER_BUTTON_WIDTH)
        .on_press(Message::Next)
        .into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use coincube_ui::font;
    use iced::{
        advanced::{
            layout as widget_layout,
            renderer::Headless,
            widget::{operation, operation::focusable, operation::Focusable, Id, Operation, Tree},
            Layout,
        },
        keyboard, mouse, Event, Rectangle, Size,
    };

    #[test]
    fn framed_policy_navigation_buttons_share_size_and_alignment() {
        use crate::installer::view::FramedGuard;
        use coincube_ui::locale::{render_in, Language};

        let renderer = renderer();
        let limits = widget_layout::Limits::new(Size::ZERO, Size::new(800.0, 768.0));
        for language in [Language::English, Language::Spanish] {
            let _frame = FramedGuard::enter("Create Vault");
            let mut view = render_in(language, || {
                inheritance::two_of_three_inheritance_description((2, 7), 42, true)
            });
            let mut tree = Tree::new(view.as_widget());
            let node = view.as_widget_mut().layout(&mut tree, &renderer, &limits);
            let footer = Layout::new(&node).children().last().expect("step footer");
            let mut controls = footer.children();
            let back = controls.next().expect("Back button").bounds();
            let next = controls.last().expect("Next button").bounds();
            assert!((back.width - next.width).abs() < 0.5);
            assert!((back.height - next.height).abs() < 0.5);
            assert!((back.y - next.y).abs() < 0.5);
        }
    }

    #[test]
    fn shared_actions_preserve_messages_and_continue_validity() {
        use crate::app::view::shared::landing::capture;
        use crate::installer::message::DefineDescriptor;
        for allow_customization in [false, true] {
            for valid in [false, true] {
                let click = |label| {
                    capture::click_text(
                        template_actions(valid, allow_customization),
                        label,
                        0,
                        (1000, 700),
                    )
                };
                assert!(matches!(
                    click("Clear All").as_slice(),
                    [Message::DefineDescriptor(DefineDescriptor::Reset)]
                ));
                let next = click("Continue");
                if valid {
                    assert!(matches!(next.as_slice(), [Message::Next]));
                } else {
                    assert!(next.is_empty());
                }
                if allow_customization {
                    assert!(matches!(
                        click("Customize").as_slice(),
                        [Message::DefineDescriptor(DefineDescriptor::ChangeTemplate(
                            DescriptorTemplate::Custom
                        ))]
                    ));
                } else {
                    let probe = capture::inspect(
                        "custom-actions",
                        template_actions(valid, false),
                        (1000, 700),
                        "dark",
                        theme::Theme::dark(),
                    );
                    assert!(!probe.contains("Customize"));
                }
            }
        }
    }

    #[derive(Default)]
    struct Probe {
        labels: Vec<(String, Rectangle)>,
        scrolls: Vec<(Rectangle, Rectangle)>,
        focus: Vec<Id>,
    }

    impl Operation for Probe {
        fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
            operate(self);
        }

        fn text(&mut self, _: Option<&Id>, bounds: Rectangle, value: &str) {
            self.labels.push((value.to_owned(), bounds));
        }

        fn focusable(&mut self, id: Option<&Id>, _: Rectangle, _: &mut dyn Focusable) {
            if let Some(id) = id {
                self.focus.push(id.clone());
            }
        }

        fn scrollable(
            &mut self,
            _: Option<&Id>,
            bounds: Rectangle,
            content: Rectangle,
            _: iced::Vector,
            _: &mut dyn iced::advanced::widget::operation::Scrollable,
        ) {
            self.scrolls.push((bounds, content));
        }
    }

    fn renderer() -> iced::Renderer {
        for bytes in font::load() {
            iced::advanced::graphics::text::font_system()
                .write()
                .unwrap()
                .load_font(bytes);
        }
        iced::futures::executor::block_on(<iced::Renderer as Headless>::new(
            font::REGULAR,
            iced::Pixels(16.0),
            Some("tiny-skia"),
        ))
        .expect("software renderer")
    }

    fn keyboard_messages(
        mut element: Element<'static, Message>,
        target: Id,
        key: keyboard::Key,
    ) -> Vec<Message> {
        let renderer = renderer();
        let size = Size::new(1440.0, 1800.0);
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &widget_layout::Limits::new(Size::ZERO, size),
        );
        let mut focus: Box<dyn Operation<()>> = Box::new(focusable::focus::<()>(target));
        loop {
            element.as_widget_mut().operate(
                &mut tree,
                Layout::new(&node),
                &renderer,
                &mut operation::black_box(focus.as_mut()),
            );
            match focus.finish() {
                operation::Outcome::None | operation::Outcome::Some(()) => break,
                operation::Outcome::Chain(next) => focus = next,
            }
        }
        let physical_key =
            keyboard::key::Physical::Unidentified(keyboard::key::NativeCode::Unidentified);
        let mut emitted = Vec::new();
        for event in [
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: key.clone(),
                modified_key: key.clone(),
                physical_key,
                location: keyboard::Location::Standard,
                modifiers: keyboard::Modifiers::empty(),
                text: None,
                repeat: false,
            }),
            Event::Keyboard(keyboard::Event::KeyReleased {
                key: key.clone(),
                modified_key: key,
                physical_key,
                location: keyboard::Location::Standard,
                modifiers: keyboard::Modifiers::empty(),
            }),
        ] {
            element.as_widget_mut().update(
                &mut tree,
                &event,
                Layout::new(&node),
                mouse::Cursor::Unavailable,
                &renderer,
                &mut iced::advanced::clipboard::Null,
                &mut iced::advanced::Shell::new(&mut emitted),
                &Rectangle::with_size(size),
            );
        }
        emitted
    }

    /// Mount the production installer view; PNGs are opt-in and contain only
    /// static public policy labels. The installer shell supplies scrolling.
    fn inspect(
        scenario: &str,
        mut element: Element<'static, Message>,
        window: (u32, u32),
        appearance: &str,
        theme: coincube_ui::theme::Theme,
    ) -> Probe {
        let mut renderer = renderer();
        let size = Size::new(window.0 as f32, window.1 as f32);
        let mut tree = Tree::new(element.as_widget());
        let node = element.as_widget_mut().layout(
            &mut tree,
            &renderer,
            &widget_layout::Limits::new(Size::ZERO, size),
        );
        assert!(
            node.size().width <= size.width + 1.0,
            "{}: root width exceeds {}",
            scenario,
            size.width
        );
        let mut probe = Probe::default();
        element
            .as_widget_mut()
            .operate(&mut tree, Layout::new(&node), &renderer, &mut probe);
        for (label, bounds) in &probe.labels {
            assert!(
                bounds.x >= -1.0 && bounds.x + bounds.width <= size.width + 1.0,
                "{} {} {:?}: {:?} exceeds width at {:?}",
                scenario,
                appearance,
                window,
                label,
                bounds
            );
        }
        assert!(
            probe.scrolls.iter().any(|(bounds, _)| {
                bounds.width <= size.width + 1.0 && bounds.height <= size.height + 1.0
            }),
            "{}: installer content has no bounded scrollable",
            scenario
        );

        if let Ok(directory) = std::env::var("R13A_CAPTURE_DIR") {
            std::fs::create_dir_all(&directory).expect("create synthetic capture directory");
            let viewport = Rectangle::with_size(size);
            let mut emitted = Vec::new();
            element.as_widget_mut().update(
                &mut tree,
                &Event::Window(iced::window::Event::RedrawRequested(
                    std::time::Instant::now(),
                )),
                Layout::new(&node),
                mouse::Cursor::Unavailable,
                &renderer,
                &mut iced::advanced::clipboard::Null,
                &mut iced::advanced::Shell::new(&mut emitted),
                &viewport,
            );
            assert!(emitted.is_empty(), "render emitted an installer intent");
            element.as_widget().draw(
                &tree,
                &mut renderer,
                &theme,
                &iced::advanced::renderer::Style {
                    text_color: theme.colors.text.primary,
                },
                Layout::new(&node),
                mouse::Cursor::Unavailable,
                &viewport,
            );
            let pixels = renderer.screenshot(
                Size::new(window.0, window.1),
                1.0,
                theme.colors.general.background,
            );
            let file = format!(
                "{scenario}-{appearance}-{}x{}-installer-synthetic.png",
                window.0, window.1
            );
            ::image::save_buffer(
                std::path::Path::new(&directory).join(file),
                &pixels,
                window.0,
                window.1,
                ::image::ColorType::Rgba8,
            )
            .expect("save synthetic policy capture");
        }
        probe
    }

    const TWO_HEIR_TITLE: &str = "2-of-3 multisig with 2-of-3 inheritance";

    #[test]
    fn two_of_three_two_heir_inheritance_card_is_listed() {
        use coincube_ui::locale::{render_in, Language};
        let chooser = |language| {
            render_in(language, || {
                inspect(
                    "chooser-two-heir",
                    choose_descriptor_template((1, 12), 41),
                    (1440, 900),
                    "dark",
                    coincube_ui::theme::Theme::dark(),
                )
            })
        };
        let english = chooser(Language::English);
        let labels: Vec<&str> = english.labels.iter().map(|(l, _)| l.as_str()).collect();
        let previous = labels
            .iter()
            .position(|label| *label == "2-of-3 multisig with inheritance")
            .expect("the 2-of-3 multisig with inheritance card");
        // Each card is its title then its line.
        assert_eq!(
            labels[previous + 2..previous + 5],
            [
                TWO_HEIR_TITLE,
                "Any two primary keys spend now; any two of three heir keys can recover later. 6 keys.",
                "Multisig with inheritance & backup recovery",
            ]
        );

        let spanish = chooser(Language::Spanish);
        for label in [
            "Multifirma 2 de 3 con herencia 2 de 3",
            "Dos claves principales cualesquiera gastan ahora; dos cualesquiera de las tres claves de herederos pueden recuperar más adelante. 6 claves.",
        ] {
            assert!(
                spanish.labels.iter().any(|(actual, _)| actual == label),
                "missing {}",
                label
            );
        }
    }

    /// The Set keys screen numbers its slots, and offers Set on the next
    /// empty one only: the inheritance keys follow all three primary keys.
    #[test]
    fn two_of_three_two_heir_inheritance_labels_its_keys() {
        use crate::{
            app::view::shared::landing::capture,
            dir::CoincubeDirectory,
            hw::HardwareWallets,
            installer::{
                context::Context,
                descriptor::KeySource,
                step::{descriptor::editor::key::SelectedKey, DefineDescriptor as KeysStep, Step},
            },
            signer::Signer,
        };
        use coincube_core::miniscript::{
            bitcoin::{bip32::DerivationPath, Network},
            descriptor::DescriptorPublicKey,
        };
        use coincube_ui::locale::{render_in, Language};
        use std::{
            str::FromStr,
            sync::{Arc, Mutex},
        };

        let network = Network::Signet;
        let dir = CoincubeDirectory::new(std::env::temp_dir());
        let mut ctx = Context::new(network, dir.clone(), None, None);
        ctx.descriptor_template = DescriptorTemplate::TwoOfThreeTwoHeirInheritance;
        let mut hws = HardwareWallets::new(dir, network);
        let mut step = KeysStep::new(
            network,
            Arc::new(Mutex::new(Signer::generate(network).unwrap())),
        );
        step.load_context(&ctx);

        let slots = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2)];
        let titles = [
            "Primary key #1",
            "Primary key #2",
            "Primary key #3",
            "Inheritance key #1",
            "Inheritance key #2",
            "Inheritance key #3",
        ];
        for filled in 0..=slots.len() {
            let screen = capture::inspect_full_window(
                "two-heir-set-keys",
                step.view(&hws, (3, 12)),
                (1024, 768),
                "dark",
                coincube_ui::theme::Theme::dark(),
            );
            let count = |needle: &str| screen.text.iter().filter(|(l, _)| l == needle).count();
            for title in titles {
                assert_eq!(count(title), 1, "{filled} set: {title}");
            }
            assert_eq!(count("Primary spending option:"), 1);
            assert_eq!(count("Inheritance recovery option:"), 1);
            assert_eq!(count("2 out of 3 keys"), 2);
            assert_eq!(count("Edit"), filled);

            if filled == slots.len() {
                assert_eq!(count("Set"), 0);
                break;
            }
            assert_eq!(count("Set"), 1, "only the next empty slot is offered");
            let clicked = capture::click_text(step.view(&hws, (3, 12)), "Set", 0, (1024, 1600));
            let expected = if filled < 3 {
                PathKind::Primary
            } else {
                PathKind::Recovery
            };
            assert!(
                matches!(
                    clicked.as_slice(),
                    [Message::DefineDescriptor(DefineDescriptor::KeysEdit(kind, slot))]
                        if *kind == expected && *slot == vec![slots[filled]]
                ),
                "{} set: {:?}",
                filled,
                clicked
            );

            let signer = Signer::generate(network).unwrap();
            let path = DerivationPath::from_str("m/48'/1'/0'/2'").unwrap();
            let key = Key {
                source: KeySource::Manual,
                name: format!("Synthetic {filled}"),
                fingerprint: signer.fingerprint(),
                key: DescriptorPublicKey::from_str(&format!(
                    "[{}/48'/1'/0'/2']{}",
                    signer.fingerprint(),
                    signer.get_extended_pubkey(&path)
                ))
                .unwrap(),
                account: None,
            };
            let _ = step.update(
                &mut hws,
                Message::DefineDescriptor(DefineDescriptor::KeysEdited(
                    vec![slots[filled]],
                    SelectedKey::New(Box::new(key)),
                )),
            );
        }

        let spanish = render_in(Language::Spanish, || {
            capture::inspect_full_window(
                "two-heir-set-keys-es",
                step.view(&hws, (3, 12)),
                (1024, 768),
                "light",
                coincube_ui::theme::Theme::light(),
            )
        });
        for n in 1..=3 {
            assert!(spanish.contains(&format!("Clave principal #{n}")));
            assert!(spanish.contains(&format!("Clave de herencia #{n}")));
        }
    }

    #[test]
    fn two_of_three_two_heir_inheritance_introduction_is_localized() {
        use crate::app::view::shared::landing::capture;
        use coincube_ui::locale::{render_in, Language};
        let introduction = |language| {
            render_in(language, || {
                capture::inspect_full_window(
                    "two-heir-introduction",
                    inheritance::two_of_three_two_heir_inheritance_description((2, 12), 42, true),
                    (1024, 768),
                    "light",
                    coincube_ui::theme::Theme::light(),
                )
            })
        };
        let english = introduction(Language::English);
        for label in [
            TWO_HEIR_TITLE,
            "You need 6 keys: three Primary Keys and three Inheritance Keys.",
            "Any two Primary Keys can spend now. After the configured inactivity delay, any two Inheritance Keys can recover your funds.",
            "Choose separate signing devices for the inheritance keys where practical.",
        ] {
            assert!(english.contains(label), "missing {}", label);
        }
        let boxes = english.text.iter().filter(|(l, _)| l == "2-of-3 multisig");
        assert_eq!(boxes.count(), 2, "both paths are a 2-of-3 multisig");
        introduction(Language::Spanish).assert_spanish("two-heir introduction");
    }

    #[test]
    fn seven_cards_dispatch_exactly_one_real_template_intent() {
        let cases = [
            (
                TWO_HEIR_TITLE,
                DescriptorTemplate::TwoOfThreeTwoHeirInheritance,
            ),
            ("Simple inheritance", DescriptorTemplate::SimpleInheritance),
            ("Expanding multisig", DescriptorTemplate::MultisigSecurity),
            (
                "2-of-3 multisig with inheritance",
                DescriptorTemplate::TwoOfThreeInheritance,
            ),
            (
                "Multisig with inheritance & backup recovery",
                DescriptorTemplate::MultisigInheritanceRecovery,
            ),
            (
                "Expanding multisig with inheritance & backup recovery",
                DescriptorTemplate::ExpandingMultisigInheritanceRecovery,
            ),
            ("Build your own", DescriptorTemplate::Custom),
        ];
        let size = Size::new(1440.0, 1800.0);
        let renderer = renderer();
        for (title, expected) in cases {
            let mut element = choose_descriptor_template((1, 12), 41);
            let mut tree = Tree::new(element.as_widget());
            let node = element.as_widget_mut().layout(
                &mut tree,
                &renderer,
                &widget_layout::Limits::new(Size::ZERO, size),
            );
            let mut probe = Probe::default();
            element
                .as_widget_mut()
                .operate(&mut tree, Layout::new(&node), &renderer, &mut probe);
            let bounds = probe
                .labels
                .iter()
                .find_map(|(label, bounds)| (label == title).then_some(*bounds))
                .unwrap_or_else(|| panic!("missing {} card in mounted chooser", title));
            let mut emitted = Vec::new();
            let cursor = mouse::Cursor::Available(bounds.center());
            for event in [
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)),
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)),
            ] {
                element.as_widget_mut().update(
                    &mut tree,
                    &event,
                    Layout::new(&node),
                    cursor,
                    &renderer,
                    &mut iced::advanced::clipboard::Null,
                    &mut iced::advanced::Shell::new(&mut emitted),
                    &Rectangle::with_size(size),
                );
            }
            assert!(
                matches!(emitted.as_slice(), [Message::FocusAction(_), Message::SelectDescriptorTemplate(actual)] if *actual == expected),
                "{}: expected focus then one matching selection, got {:?}",
                title,
                emitted
            );
        }
    }

    #[test]
    fn template_actions_have_stable_instance_scopes_and_activate_once_by_keyboard() {
        let first = inspect(
            "first-instance",
            choose_descriptor_template((1, 12), 1001),
            (1440, 900),
            "dark",
            coincube_ui::theme::Theme::dark(),
        );
        let same = inspect(
            "same-instance",
            choose_descriptor_template((1, 12), 1001),
            (1440, 900),
            "dark",
            coincube_ui::theme::Theme::dark(),
        );
        let other = inspect(
            "other-instance",
            choose_descriptor_template((1, 12), 1002),
            (1440, 900),
            "dark",
            coincube_ui::theme::Theme::dark(),
        );
        let first_id = Id::from("tenshu.installer.vault.template.1001.simple");
        let other_id = Id::from("tenshu.installer.vault.template.1002.simple");
        assert!(first.focus.contains(&first_id));
        assert!(same.focus.contains(&first_id));
        assert!(!other.focus.contains(&first_id));
        assert!(other.focus.contains(&other_id));

        for (id, expected) in [
            ("simple", DescriptorTemplate::SimpleInheritance),
            ("expanding", DescriptorTemplate::MultisigSecurity),
            (
                "multisig-inheritance",
                DescriptorTemplate::TwoOfThreeInheritance,
            ),
            (
                "multisig-two-heir",
                DescriptorTemplate::TwoOfThreeTwoHeirInheritance,
            ),
            (
                "multisig-backup",
                DescriptorTemplate::MultisigInheritanceRecovery,
            ),
            (
                "expanding-backup",
                DescriptorTemplate::ExpandingMultisigInheritanceRecovery,
            ),
            ("custom", DescriptorTemplate::Custom),
        ] {
            for key in [
                keyboard::Key::Named(keyboard::key::Named::Enter),
                keyboard::Key::Named(keyboard::key::Named::Space),
            ] {
                let target = Id::from(format!("tenshu.installer.vault.template.1001.{}", id));
                let emitted =
                    keyboard_messages(choose_descriptor_template((1, 12), 1001), target, key);
                assert!(
                    matches!(emitted.as_slice(), [Message::SelectDescriptorTemplate(actual)] if *actual == expected),
                    "{}: keyboard must select exactly once, got {:?}",
                    id,
                    emitted
                );
            }
        }

        let next = keyboard_messages(
            inheritance::inheritance_template_description((2, 12), 1003, false),
            Id::from("tenshu.installer.vault.intro.1003.next"),
            keyboard::Key::Named(keyboard::key::Named::Enter),
        );
        assert!(matches!(next.as_slice(), [Message::Next]));
    }

    #[test]
    fn remote_keychain_tip_is_shown_only_when_step_supplies_picker_eligibility() {
        let unavailable = inspect(
            "keychain-unavailable",
            inheritance::inheritance_template_description((2, 12), 2001, false),
            (1024, 768),
            "dark",
            coincube_ui::theme::Theme::dark(),
        );
        let available = inspect(
            "keychain-available",
            inheritance::inheritance_template_description((2, 12), 2002, true),
            (1024, 768),
            "dark",
            coincube_ui::theme::Theme::dark(),
        );
        let tip = "A family member or friend can contribute a Mobile key remotely.";
        assert!(!unavailable.labels.iter().any(|(label, _)| label == tip));
        assert!(available.labels.iter().any(|(label, _)| label == tip));
    }

    #[test]
    fn chooser_and_seven_introductions_mount_at_compact_and_wide_sizes() {
        type View = fn((usize, usize), u64, bool) -> Element<'static, Message>;
        let introductions: [(&str, View, &[&str]); 7] = [
            (
                "simple",
                inheritance::inheritance_template_description,
                &[
                    "Simple inheritance wallet",
                    "Primary Key",
                    "Inheritance Key",
                ],
            ),
            (
                "expanding",
                multisig_security_wallet::multisig_security_template_description,
                &[
                    "Expanding multisig wallet",
                    "2-of-2 multisig",
                    "2-of-3 multisig",
                ],
            ),
            (
                "multisig-inheritance",
                inheritance::two_of_three_inheritance_description,
                &["2-of-3 multisig with inheritance", "Inheritance Key"],
            ),
            (
                "multisig-two-heir",
                inheritance::two_of_three_two_heir_inheritance_description,
                &[TWO_HEIR_TITLE, "2-of-3 multisig"],
            ),
            (
                "multisig-backup",
                multisig_security_wallet::multisig_inheritance_recovery_description,
                &[
                    "Multisig with inheritance & backup recovery",
                    "Second recovery policy",
                ],
            ),
            (
                "expanding-backup",
                multisig_security_wallet::expanding_multisig_inheritance_recovery_description,
                &[
                    "Expanding multisig with inheritance & backup recovery",
                    "2-of-6 multisig",
                ],
            ),
            (
                "custom",
                custom::custom_template_description,
                &["Build your own", "Primary Keys", "Recovery Keys"],
            ),
        ];
        for (appearance, theme) in [
            ("dark", coincube_ui::theme::Theme::dark()),
            ("light", coincube_ui::theme::Theme::light()),
        ] {
            for window in [(1024, 768), (1440, 900)] {
                let chooser = inspect(
                    "chooser",
                    choose_descriptor_template((1, 12), 41),
                    window,
                    appearance,
                    theme,
                );
                for title in [
                    "Simple inheritance",
                    "Expanding multisig",
                    "2-of-3 multisig with inheritance",
                    TWO_HEIR_TITLE,
                    "Multisig with inheritance & backup recovery",
                    "Expanding multisig with inheritance & backup recovery",
                    "Build your own",
                ] {
                    assert_eq!(
                        chooser
                            .labels
                            .iter()
                            .filter(|(label, _)| label == title)
                            .count(),
                        1,
                        "missing or duplicate chooser card {}",
                        title
                    );
                }
                for (scenario, view, required) in introductions {
                    let content = inspect(
                        scenario,
                        view((2, 12), 42, false),
                        window,
                        appearance,
                        theme,
                    );
                    for label in required {
                        assert!(
                            content.labels.iter().any(|(actual, _)| actual == label),
                            "{}: missing {}",
                            scenario,
                            label
                        );
                    }
                    assert!(
                        content.labels.iter().any(|(label, _)| label == "Next"),
                        "{}: Next action missing",
                        scenario
                    );
                }
            }
        }
    }
}
