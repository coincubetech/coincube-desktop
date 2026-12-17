#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{error::Error, io::Write, path::PathBuf, process, str::FromStr};

use iced::{Settings, Size};
use tracing::error;
use tracing_subscriber::filter::LevelFilter;

use coincube_core::miniscript::bitcoin;
use coincube_ui::{font, image};

use coincube_gui::{
    app::settings::global::{GlobalSettings, WindowConfig},
    daemon::stopping,
    dir::CoincubeDirectory,
    gui::{Config, GUI},
    node::bitcoind::{delete_all_bitcoind_locks_for_process, wait_for_managed_node_cleanup},
    VERSION,
};

#[derive(Debug, PartialEq)]
enum Arg {
    DatadirPath(CoincubeDirectory),
    Network(bitcoin::Network),
}

fn parse_args(args: Vec<String>) -> Result<Vec<Arg>, Box<dyn Error>> {
    let mut res = Vec::new();

    if args.len() > 1 && (args[1] == "--version" || args[1] == "-v") {
        eprintln!("{}", VERSION);
        process::exit(1);
    }

    if args.len() > 1 && (args[1] == "--help" || args[1] == "-h") {
        eprintln!(
            r#"
Usage: coincube-gui [OPTIONS]

Options:
    --datadir <PATH>    Path of coincube datadir
    -v, --version       Display coincube-gui version
    -h, --help          Print help
    --resume-legacy-full-wipe <DATADIR> <CUBE-ID>
                        Reauthorize an interrupted legacy FULL wipe using its full-wipe duress PIN
                        on standard input. See docs/USAGE.md before using this command.
    --bitcoin           Use bitcoin network
    --testnet           Use testnet network
    --signet            Use signet network
    --regtest           Use regtest network
        "#
        );
        process::exit(1);
    }

    for (i, arg) in args.iter().enumerate() {
        if arg == "--datadir" {
            if let Some(a) = args.get(i + 1) {
                res.push(Arg::DatadirPath(CoincubeDirectory::new(PathBuf::from(a))));
            } else {
                return Err("missing arg to --datadir".into());
            }
        } else if arg.contains("--") {
            let network = bitcoin::Network::from_str(args[i].trim_start_matches("--"))?;
            res.push(Arg::Network(network));
        }
    }

    Ok(res)
}

#[cfg(debug_assertions)]
fn load_dotenv() {
    if let Err(e) = dotenvy::dotenv() {
        if !e.not_found() {
            eprintln!("DOTENV LOAD ERROR: {}", e);
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    if cfg!(all(feature = "test-kdf", debug_assertions)) {
        return Err(
            "refusing to run coincube with `test-kdf` enabled; rebuild without `--features test-kdf`"
                .into(),
        );
    }

    #[cfg(all(feature = "integration-tests", target_os = "macos"))]
    coincube_gui::qa_recovery_controls::bootstrap(&std::env::args().collect::<Vec<_>>())?;

    // Load .env for runtime env var overrides (COINCUBE_API_URL, etc.) ONLY in
    // debug builds so developers can point at local services without rebuilding.
    // Release builds must never load an untrusted .env from the working directory
    // (which could redirect API endpoints or override runtime configuration).
    // Comes first so everything below reads one settled environment — notably
    // COINCUBE_LINUX_BACKEND. Real session variables still win: dotenvy only
    // fills in names that are not already set.
    #[cfg(debug_assertions)]
    load_dotenv();

    // Steer winit onto XWayland so the window manager draws a movable frame,
    // when that is possible and the user has not asked otherwise. Must run
    // before anything spawns a thread: it edits the environment, and neither
    // `dotenvy` above nor `parse_args` below starts one. See
    // `coincube_gui::linux_backend` for the whole rationale and the
    // COINCUBE_LINUX_BACKEND escape hatch.
    #[cfg(target_os = "linux")]
    coincube_gui::linux_backend::prefer_x11_over_wayland();

    let argv: Vec<_> = std::env::args().collect();
    if argv
        .get(1)
        .is_some_and(|arg| arg == "--resume-legacy-full-wipe")
    {
        use std::io::{IsTerminal, Read};
        let [_, _, root, cube_id] = argv.as_slice() else {
            return Err("Expected --resume-legacy-full-wipe <DATADIR> <CUBE-ID>.".into());
        };
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            return Err(
                "Use a hidden PIN prompt piped to standard input as described in docs/USAGE.md."
                    .into(),
            );
        }
        let root = std::path::Path::new(root);
        if !std::fs::symlink_metadata(root)?.is_dir() {
            return Err("Expected the existing COINCUBE data directory.".into());
        }
        coincube_gui::services::duress::journal::resume_legacy_full_wipe(root, cube_id, || {
            let mut input = zeroize::Zeroizing::new(String::with_capacity(7));
            stdin.lock().take(7).read_to_string(&mut input)?;
            let len = input.trim_end_matches(['\r', '\n']).len();
            input.truncate(len);
            Ok(input)
        })?;
        eprintln!("Full-wipe intent confirmed. Start COINCUBE Desktop with this data folder to complete the wipe.");
        return Ok(());
    }
    let args = parse_args(argv)?;
    let config = match args.as_slice() {
        [] => {
            let datadir_path = CoincubeDirectory::new_default().unwrap();
            Config::new(datadir_path, None)
        }
        [Arg::Network(network)] => {
            let datadir_path = CoincubeDirectory::new_default().unwrap();
            Config::new(datadir_path, Some(*network))
        }
        [Arg::DatadirPath(datadir_path)] => Config::new(datadir_path.clone(), None),
        [Arg::DatadirPath(datadir_path), Arg::Network(network)]
        | [Arg::Network(network), Arg::DatadirPath(datadir_path)] => {
            Config::new(datadir_path.clone(), Some(*network))
        }
        _ => {
            return Err("Unknown args combination".into());
        }
    };

    // The final-root creator proof must precede the logger's create_dir_all,
    // all global side reads, and GUI construction. Both default and --datadir
    // reach this same boundary. A malformed global file remains untouched;
    // GUI's strict load will keep the first view masked and offer a retry.
    if let Err(error) = config.coincube_directory.bootstrap_privacy()? {
        eprintln!("{}", error);
    }

    let log_level = if let Ok(l) = std::env::var("LOG_LEVEL") {
        Some(LevelFilter::from_str(&l)?)
    } else {
        None
    };

    setup_panic_hook(&config.coincube_directory);

    let settings = Settings {
        id: Some("Vault".to_string()),
        antialiasing: true,
        vsync: true,
        default_text_size: 14u32.into(),
        default_font: coincube_ui::font::REGULAR,
        fonts: font::load(),
    };

    let global_config_path = GlobalSettings::path(&config.coincube_directory);

    // Load the persisted hardware-advisory dismissals before any view runs.
    // Device rows read this mirror synchronously while rendering; until it is
    // loaded nothing reads as dismissed, so an advisory can only ever show
    // more than the user asked for, never less.
    coincube_gui::hw_advisory::dismissals::init(global_config_path.clone());

    let initial_size = if let Some(WindowConfig { width, height }) =
        GlobalSettings::load_window_config(&global_config_path)
    {
        Size { width, height }
    } else {
        iced::window::Settings::default().size
    };
    // The saved size is at 100%, and iced opens the window at size × zoom.
    let zoom = GlobalSettings::load_preferences(&global_config_path)
        .map(|preferences| preferences.zoom)
        .unwrap_or_default();
    let initial_size = initial_size * (1.0 / zoom.factor());

    let window_settings = window_settings(initial_size);

    let result = iced::application(
        move || GUI::new(config.clone(), log_level),
        GUI::update,
        GUI::view,
    )
    .title(GUI::title)
    .theme(GUI::theme)
    .scale_factor(GUI::scale_factor)
    .subscription(GUI::subscription)
    .settings(settings)
    .window(window_settings)
    .run();
    wait_for_shutdown();
    if let Err(e) = result {
        log::error!("{}", e);
        Err(format!("Failed to launch UI: {}", e).into())
    } else {
        Ok(())
    }
}

fn wait_for_shutdown() {
    // A Cube locked just before quitting may still be stopping its daemon.
    if !stopping::wait_for_all(std::time::Duration::from_secs(120)) {
        tracing::warn!("Timed out waiting for a daemon to stop");
    }
    // Final-owner release runs off the UI thread. Keep a normal process exit
    // from abandoning that work after the last window closes.
    if !wait_for_managed_node_cleanup(std::time::Duration::from_secs(120)) {
        tracing::warn!(
            "Timed out waiting for managed-node cleanup; remaining owner locks will be reconciled on the next start"
        );
    }
}

fn window_settings(initial_size: Size) -> iced::window::Settings {
    #[allow(unused_mut)]
    let mut settings = iced::window::Settings {
        size: initial_size,
        icon: Some(image::coincube_window_icon()),
        position: iced::window::Position::Centered,
        min_size: Some(Size {
            width: 1024.0,
            height: 768.0,
        }),
        exit_on_close_request: false,
        ..Default::default()
    };

    #[cfg(target_os = "linux")]
    {
        settings.platform_specific = iced::window::settings::PlatformSpecific {
            application_id: "CoincubeVault".to_string(),
            ..Default::default()
        };
    }

    settings
}

// A panic in any thread should stop the main thread, and print the panic.
fn setup_panic_hook(coincube_directory: &CoincubeDirectory) {
    let bitcoind_dir = coincube_directory.bitcoind_directory();
    std::panic::set_hook(Box::new(move |panic_info| {
        error!("Panic occurred");
        if let Err(e) = delete_all_bitcoind_locks_for_process(bitcoind_dir.clone()) {
            error!("Failed to delete internal bitcoind locks: {}", e);
        }
        let file = panic_info
            .location()
            .map(|l| l.file())
            .unwrap_or_else(|| "'unknown'");
        let line = panic_info
            .location()
            .map(|l| l.line().to_string())
            .unwrap_or_else(|| "'unknown'".to_string());

        let bt = backtrace::Backtrace::new();
        let info = panic_info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| panic_info.payload().downcast_ref::<String>().cloned());
        error!(
            "panic occurred at line {} of file {}: {:?}\n{:?}",
            line, file, info, bt
        );

        std::io::stdout().flush().expect("Flushing stdout");
        std::process::exit(1);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use coincube_gui::dir::CoincubeDirectory;

    #[test]
    fn window_settings_allow_compact_shell_size() {
        let settings = window_settings(Size::new(1440.0, 900.0));
        assert_eq!(settings.min_size, Some(Size::new(1024.0, 768.0)));
    }

    /// The removed live-testing launch gate no longer exists: Split coins
    /// follows Bitcoin Blake2b being on, not a launch flag.
    #[test]
    fn the_removed_split_launch_flag_is_not_an_option() {
        assert!(parse_args(vec!["coincube".into(), "--enable-btcb2-split".into()]).is_err());
    }

    #[test]
    fn test_parse_args() {
        assert!(parse_args(vec!["--meth".into()]).is_err());
        assert!(parse_args(vec!["--datadir".into()]).is_err());
        assert_eq!(
            Some(vec![Arg::Network(bitcoin::Network::Regtest)]),
            parse_args(vec!["--regtest".into()]).ok()
        );
        assert_eq!(
            Some(vec![
                Arg::DatadirPath(CoincubeDirectory::new(PathBuf::from("hello"))),
                Arg::Network(bitcoin::Network::Testnet)
            ]),
            parse_args(
                "--datadir hello --testnet"
                    .split(' ')
                    .map(|a| a.to_string())
                    .collect()
            )
            .ok()
        );
        assert_eq!(
            Some(vec![
                Arg::Network(bitcoin::Network::Testnet),
                Arg::DatadirPath(CoincubeDirectory::new(PathBuf::from("hello"))),
            ]),
            parse_args(
                "--testnet --datadir hello"
                    .split(' ')
                    .map(|a| a.to_string())
                    .collect()
            )
            .ok()
        );
    }
}
