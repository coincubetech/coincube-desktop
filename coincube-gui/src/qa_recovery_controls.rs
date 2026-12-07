//! Live public layout of the Recovery Kit entry points in a fresh QA profile.
//! No input values, rendered text, clipboard, or screenshot data is read.

use coincube_core::miniscript::bitcoin::hashes::{sha256, Hash};
use coincube_ui::widget::Element;
use iced::advanced::widget::{operation, Id, Operation};
use iced::{Rectangle, Task, Vector};
use serde::Serialize;
use std::collections::BTreeMap;
use std::convert::TryFrom;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

static SESSION: OnceLock<Session> = OnceLock::new();

struct Session {
    profile: PathBuf,
    connect_service: String,
    title: String,
    boot_id: uuid::Uuid,
    activation_requested: AtomicBool,
}

impl Session {
    fn new(profile: &Path, root: &Path) -> Self {
        let scope = sha256::Hash::hash(root.as_os_str().as_bytes());
        let profile_scope = sha256::Hash::hash(profile.as_os_str().as_bytes()).to_string();
        Self {
            profile: profile.to_owned(),
            connect_service: format!("io.coincube.desktop.qa.connect.{scope}"),
            title: format!("COINCUBE QA Recovery {}", &profile_scope[..16]),
            boot_id: uuid::Uuid::new_v4(),
            activation_requested: AtomicBool::new(false),
        }
    }
}
static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const ROOT_WIDGET: &str = "qa.recovery.public_layout";
pub(crate) const INTERVAL: std::time::Duration = std::time::Duration::from_millis(400);

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Unavailable,
    ColdcardAdvisory,
    BitboxAdvisory,
    Launcher,
    ChooseTestnet,
    NetworkMenu,
    Preferences,
    RestoreHub,
    CreateForm,
    CreateBackupChoice,
}

impl Stage {
    fn selectors(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Unavailable => &[],
            Self::ColdcardAdvisory | Self::BitboxAdvisory => &[(
                "tenshu.launcher.advisory.acknowledge",
                "acknowledge_advisory",
            )],
            Self::Launcher => &[
                ("tenshu.launcher.catalog:control:create", "create_cube"),
                ("tenshu.launcher.catalog:control:import", "open_restore"),
            ],
            Self::ChooseTestnet => &[
                (
                    "tenshu.launcher.catalog:control:settings",
                    "open_preferences",
                ),
                (
                    "tenshu.launcher.catalog:control:network",
                    "open_network_menu",
                ),
            ],
            Self::NetworkMenu => &[
                ("tenshu.launcher.network.Testnet4", "select_testnet4"),
                (
                    "tenshu.launcher.network.BitcoinBlake2bTestnet4",
                    "select_blake2b_testnet4",
                ),
            ],
            Self::Preferences => &[
                ("tenshu.preferences.close", "close_preferences"),
                ("tenshu.preferences.section.developer", "developer_section"),
                ("tenshu.preferences.developer-mode", "developer_mode"),
                ("tenshu.preferences.bitcoin-blake2b-beta", "blake2b_beta"),
            ],
            Self::RestoreHub => &[
                ("tenshu.restore:start:kit-file", "restore_kit_file"),
                ("tenshu.restore:advanced", "advanced_restore"),
            ],
            Self::CreateForm => &[
                ("tenshu.create:close", "close_create"),
                ("tenshu.create:import-or-restore", "restore_instead"),
                ("tenshu.create:cube-submit", "submit_create"),
            ],
            Self::CreateBackupChoice => &[("tenshu.create:backup-kit", "back_up_recovery_kit")],
        }
    }
}

/// Opt-in is accepted before the app can open a default wallet directory.
/// A caller may observe only a new owner-only profile using the Testnet4 launch argument.
pub fn bootstrap(args: &[String]) -> Result<(), &'static str> {
    let qa_only = option_env!("COINCUBE_QA_PUBLIC_CONTROL_BUILD") == Some("1");
    let opted_in = std::env::var("COINCUBE_QA_PUBLIC_CONTROLS").as_deref() == Ok("1");
    if !qa_only && !opted_in {
        return Ok(());
    }
    if !qa_only || !opted_in {
        return Err("QA public controls require their dedicated build and isolated session");
    }
    let [_, datadir, profile, chain] = args else {
        return Err("QA public controls require a new private Testnet4 profile");
    };
    if datadir != "--datadir" || chain != "--testnet4" {
        return Err("QA public controls require a new private Testnet4 profile");
    }
    let path = Path::new(profile);
    let private = |path: &Path| {
        let Ok(metadata) = path.symlink_metadata() else {
            return false;
        };
        // SAFETY: geteuid has no preconditions or borrowed data.
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.permissions().mode() & 0o777 == 0o700
    };
    let Some(root) = path.parent() else {
        return Err("QA public controls require a new private Testnet4 profile");
    };
    if !path.is_absolute()
        || path.canonicalize().ok().as_deref() != Some(path)
        || !private(root)
        || !private(path)
        || !fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
    {
        return Err("QA public controls require a new private Testnet4 profile");
    }
    // Both QA profiles under the same run root can use its own Connect
    // session. Normal development and release sessions are outside this scope.
    SESSION
        .set(Session::new(path, root))
        .map_err(|_| "QA public controls are already bound")
}

pub(crate) fn active() -> bool {
    SESSION.get().is_some()
}

pub(crate) fn title() -> Option<&'static str> {
    SESSION.get().map(|session| session.title.as_str())
}

#[cfg(not(test))]
pub(crate) fn connect_service() -> Option<&'static str> {
    SESSION
        .get()
        .map(|session| session.connect_service.as_str())
}

pub(crate) fn view<'a, M: 'a>(content: Element<'a, M>) -> Element<'a, M> {
    iced::widget::container(content)
        .id(Id::new(ROOT_WIDGET))
        .width(iced::Length::Fill)
        .height(iced::Length::Fill)
        .into()
}

#[derive(Clone, Copy, Debug, Serialize)]
struct Bounds {
    x: f32,
    y: f32,
    width: f32,
    height: f32,
}

impl From<Rectangle> for Bounds {
    fn from(value: Rectangle) -> Self {
        Self {
            x: value.x,
            y: value.y,
            width: value.width,
            height: value.height,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
struct Control {
    bounds: Bounds,
    focused: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Layout {
    stage: Stage,
    scale: f32,
    bounds: Option<Bounds>,
    advisory_viewport: Option<Bounds>,
    controls: BTreeMap<&'static str, Control>,
    developer_mode: Option<bool>,
    blake2b_beta: Option<bool>,
    chain: Option<&'static str>,
    ambiguous: bool,
}

struct Collect {
    layout: Layout,
    offset: Vector,
    clip: Option<Rectangle>,
    next_scroll: Option<(Vector, Option<Rectangle>)>,
}

impl Collect {
    fn new(
        stage: Stage,
        scale: f32,
        preferences: Option<(bool, bool)>,
        chain: Option<&'static str>,
    ) -> Self {
        Self {
            layout: Layout {
                stage,
                scale,
                bounds: None,
                advisory_viewport: None,
                controls: BTreeMap::new(),
                developer_mode: preferences.map(|value| value.0),
                blake2b_beta: preferences.map(|value| value.1),
                chain,
                ambiguous: false,
            },
            offset: Vector::ZERO,
            clip: None,
            next_scroll: None,
        }
    }
}

impl Operation<Layout> for Collect {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation<Layout>)) {
        let prior = (self.offset, self.clip);
        if let Some((offset, clip)) = self.next_scroll.take() {
            self.offset = offset;
            self.clip = clip;
        }
        operate(self);
        (self.offset, self.clip) = prior;
    }

    fn container(&mut self, id: Option<&Id>, bounds: Rectangle) {
        if id == Some(&Id::new(ROOT_WIDGET)) {
            self.layout.ambiguous |= self.layout.bounds.replace(bounds.into()).is_some();
            self.clip = Some(bounds);
        }
    }

    fn scrollable(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        _: Rectangle,
        translation: Vector,
        _: &mut dyn operation::Scrollable,
    ) {
        let visible = self
            .clip
            .and_then(|clip| clip.intersection(&(bounds + self.offset)));
        if matches!(
            self.layout.stage,
            Stage::ColdcardAdvisory | Stage::BitboxAdvisory
        ) && id == Some(&Id::new("tenshu.launcher.advisory.scroll"))
        {
            self.layout.advisory_viewport = visible.map(Into::into);
        }
        self.next_scroll = Some((self.offset - translation, visible));
    }

    fn focusable(
        &mut self,
        id: Option<&Id>,
        bounds: Rectangle,
        state: &mut dyn operation::Focusable,
    ) {
        let Some((_, role)) = self
            .layout
            .stage
            .selectors()
            .iter()
            .find(|(selector, _)| id == Some(&Id::new(*selector)))
        else {
            return;
        };
        let Some(visible) = self
            .clip
            .and_then(|clip| clip.intersection(&(bounds + self.offset)))
        else {
            return;
        };
        let control = Control {
            bounds: visible.into(),
            focused: state.is_focused(),
        };
        self.layout.ambiguous |= self.layout.controls.insert(role, control).is_some();
    }

    fn finish(&self) -> operation::Outcome<Layout> {
        let mut layout = self.layout.clone();
        if layout.ambiguous || layout.bounds.is_none() {
            layout.controls.clear();
        }
        operation::Outcome::Some(layout)
    }
}

pub(crate) fn collect(
    stage: Stage,
    scale: f32,
    preferences: Option<(bool, bool)>,
    chain: Option<&'static str>,
) -> Task<Layout> {
    iced_runtime::task::widget(Collect::new(stage, scale, preferences, chain))
}

/// Request activation after the fixture's first visible layout has rendered.
fn request_initial_activation(session: &Session, layout: &Layout) {
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send, sel, MainThreadMarker};

    if layout.ambiguous
        || layout.controls.is_empty()
        || MainThreadMarker::new().is_none()
        || session.activation_requested.swap(true, Ordering::Relaxed)
        || crate::app::settings::system_accessibility::owns_foreground()
    {
        return;
    }
    // SAFETY: AppKit is accessed on the main thread. The shared application
    // belongs to this already-admitted QA process. Activation is a request,
    // and neither this call nor its return value authorizes input.
    unsafe {
        let app: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
        if app.is_null() {
            return;
        }
        let modern: bool = msg_send![app, respondsToSelector: sel!(activate)];
        if modern {
            let (): () = msg_send![app, activate];
        } else {
            let (): () = msg_send![app, activateIgnoringOtherApps: false];
        }
    }
}

pub(crate) fn publish(layout: Layout) -> std::io::Result<()> {
    #[derive(Serialize)]
    struct Receipt {
        version: u8,
        pid: u32,
        sequence: u64,
        boot_id: uuid::Uuid,
        written_unix_ms: u64,
        owns_foreground: bool,
        layout: Layout,
    }

    let Some(session) = SESSION.get() else {
        return Ok(());
    };
    request_initial_activation(session, &layout);
    let owns_foreground = crate::app::settings::system_accessibility::owns_foreground();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(std::io::Error::other)?;
    let written_unix_ms = u64::try_from(now.as_millis()).map_err(std::io::Error::other)?;
    let receipt = Receipt {
        version: 1,
        pid: std::process::id(),
        sequence: SEQUENCE.fetch_add(1, Ordering::Relaxed),
        boot_id: session.boot_id,
        written_unix_ms,
        owns_foreground,
        layout,
    };
    let mut file = tempfile::NamedTempFile::new_in(&session.profile)?;
    serde_json::to_writer(file.as_file_mut(), &receipt)?;
    file.flush()?;
    file.persist(session.profile.join("qa-public-recovery-controls.json"))?;
    Ok(())
}

#[cfg(test)]
pub(crate) async fn mapped_roles<M>(stage: Stage, element: Element<'_, M>) -> Vec<&'static str> {
    use iced::advanced::{layout, renderer::Headless, widget::Tree, Layout as WidgetLayout};
    let mut element = view(element);
    let renderer = <iced::Renderer as Headless>::new(
        coincube_ui::font::REGULAR,
        iced::Pixels(14.0),
        Some("tiny-skia"),
    )
    .await
    .expect("software renderer");
    let mut tree = Tree::new(element.as_widget());
    let node = element.as_widget_mut().layout(
        &mut tree,
        &renderer,
        &layout::Limits::new(iced::Size::ZERO, iced::Size::new(1024.0, 768.0)),
    );
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut collect = operation::map(Collect::new(stage, 1.0, None, None), move |layout| {
        sender.send(layout).expect("layout receiver");
    });
    element
        .as_widget_mut()
        .operate(&mut tree, WidgetLayout::new(&node), &renderer, &mut collect);
    assert!(matches!(collect.finish(), operation::Outcome::Some(())));
    receiver
        .try_recv()
        .expect("mapped live layout")
        .controls
        .into_keys()
        .collect()
}

#[cfg(test)]
#[test]
fn connect_service_cannot_collide_with_a_personal_or_other_run_session() {
    let first_root = Path::new("/private/tmp/example-qa-run-one");
    let second_root = Path::new("/private/tmp/example-qa-run-two");
    let original = Session::new(&first_root.join("original"), first_root);
    let restored = Session::new(&first_root.join("restore"), first_root);
    let unrelated = Session::new(&second_root.join("original"), second_root);
    assert_eq!(original.connect_service, restored.connect_service);
    assert_ne!(original.connect_service, unrelated.connect_service);
    assert!(original
        .connect_service
        .starts_with("io.coincube.desktop.qa.connect."));
}
