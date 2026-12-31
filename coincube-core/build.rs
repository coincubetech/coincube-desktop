//! Load `COINCUBE_ENABLE_QUANTUM_HARDENING` from the same build source as
//! `coincube-gui/build.rs` (process env takes precedence over `../.env`).
//!
//! Written without extra dependencies so `coincube-core/Cargo.toml` and
//! `Cargo.lock` stay untouched.

use std::env;
use std::fs;
use std::path::Path;

const KEY: &str = "COINCUBE_ENABLE_QUANTUM_HARDENING";

fn main() {
    println!("cargo:rerun-if-changed=../.env");
    println!("cargo:rerun-if-env-changed={}", KEY);

    // Process environment wins, matching `dotenvy::dotenv()` in coincube-gui/build.rs.
    if env::var_os(KEY).is_some() {
        return;
    }

    if let Some(value) = read_dotenv_value(Path::new("../.env"), KEY) {
        println!("cargo:rustc-env={}={}", KEY, value);
    }
}

fn read_dotenv_value(path: &Path, key: &str) -> Option<String> {
    let contents = fs::read_to_string(path).ok()?;
    for raw_line in contents.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim_start();
        }
        let (k, v) = match line.split_once('=') {
            Some(pair) => pair,
            None => continue,
        };
        if k.trim() != key {
            continue;
        }
        let v = v.trim();
        let parsed = if let Some(stripped) = v.strip_prefix('"') {
            match stripped.find('"') {
                Some(end) => stripped[..end].to_string(),
                None => stripped.to_string(),
            }
        } else if let Some(stripped) = v.strip_prefix('\'') {
            match stripped.find('\'') {
                Some(end) => stripped[..end].to_string(),
                None => stripped.to_string(),
            }
        } else {
            // Strip inline comments preceded by whitespace in unquoted values.
            match v.find(" #") {
                Some(idx) => v[..idx].trim_end().to_string(),
                None => v.to_string(),
            }
        };
        return Some(parsed);
    }
    None
}
