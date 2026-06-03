//! Layered configuration per SDS-8 §13.
//!
//! Precedence (later layers override earlier):
//!   1. /etc/lamboot-capcheck/config.toml
//!   2. $XDG_CONFIG_HOME/lamboot-capcheck/config.toml (or ~/.config/...)
//!   3. CAPCHECK_* environment variables
//!   4. CLI flags
//!
//! Layers 1–3 are merged at startup into `Config`; the CLI then overlays
//! its own non-default values via `Config::apply_cli()`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Config {
    pub format: Option<String>,
    pub no_color: Option<bool>,
    pub redact: Option<bool>,
    pub strict: Option<bool>,
    pub exit_on_fail: Option<bool>,
    pub timeout_secs: Option<u64>,
    pub threads: Option<usize>,
    pub plugin_dirs: Vec<PathBuf>,
    pub no_plugins: Option<bool>,
    pub offline_bundle: Option<PathBuf>,
    pub target_root: Option<PathBuf>,
    pub lamboot: Option<bool>,
}

impl Config {
    /// Load and merge all configured layers. Failures to read or parse a
    /// layer are logged but not fatal.
    pub fn load_layered() -> Self {
        let mut cfg = Self::default();
        // 1) /etc
        if let Some(c) = read_toml("/etc/lamboot-capcheck/config.toml") {
            cfg = c;
        }
        // 2) XDG
        let xdg = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .map(|h| PathBuf::from(h).join(".config"))
            });
        if let Some(base) = xdg {
            let p = base.join("lamboot-capcheck/config.toml");
            if let Some(c) = read_toml(p) {
                cfg = c.merge_over(&cfg);
            }
        }
        // 3) env
        cfg = cfg.apply_env();
        cfg
    }

    pub fn apply_env(mut self) -> Self {
        if let Ok(v) = std::env::var("CAPCHECK_FORMAT") {
            self.format = Some(v);
        }
        if let Ok(v) = std::env::var("CAPCHECK_NO_COLOR") {
            self.no_color = Some(parse_bool(&v));
        }
        if let Ok(v) = std::env::var("CAPCHECK_REDACT") {
            self.redact = Some(parse_bool(&v));
        }
        if let Ok(v) = std::env::var("CAPCHECK_STRICT") {
            self.strict = Some(parse_bool(&v));
        }
        if let Ok(v) = std::env::var("CAPCHECK_TIMEOUT_SECS")
            && let Ok(n) = v.parse()
        {
            self.timeout_secs = Some(n);
        }
        if let Ok(v) = std::env::var("CAPCHECK_THREADS")
            && let Ok(n) = v.parse()
        {
            self.threads = Some(n);
        }
        if let Ok(v) = std::env::var("CAPCHECK_OFFLINE_BUNDLE") {
            self.offline_bundle = Some(PathBuf::from(v));
        }
        if let Ok(v) = std::env::var("CAPCHECK_TARGET_ROOT") {
            self.target_root = Some(PathBuf::from(v));
        }
        if let Ok(v) = std::env::var("CAPCHECK_PLUGIN_DIR") {
            for p in v.split(':') {
                if !p.is_empty() {
                    self.plugin_dirs.push(PathBuf::from(p));
                }
            }
        }
        if let Ok(v) = std::env::var("CAPCHECK_NO_PLUGINS") {
            self.no_plugins = Some(parse_bool(&v));
        }
        if let Ok(v) = std::env::var("CAPCHECK_LAMBOOT") {
            self.lamboot = Some(parse_bool(&v));
        }
        self
    }

    /// Self overrides other. Only Some() values in self replace other's.
    fn merge_over(self, other: &Self) -> Self {
        Self {
            format: self.format.clone().or_else(|| other.format.clone()),
            no_color: self.no_color.or(other.no_color),
            redact: self.redact.or(other.redact),
            strict: self.strict.or(other.strict),
            exit_on_fail: self.exit_on_fail.or(other.exit_on_fail),
            timeout_secs: self.timeout_secs.or(other.timeout_secs),
            threads: self.threads.or(other.threads),
            plugin_dirs: if self.plugin_dirs.is_empty() {
                other.plugin_dirs.clone()
            } else {
                self.plugin_dirs
            },
            no_plugins: self.no_plugins.or(other.no_plugins),
            offline_bundle: self.offline_bundle.or_else(|| other.offline_bundle.clone()),
            target_root: self.target_root.or_else(|| other.target_root.clone()),
            lamboot: self.lamboot.or(other.lamboot),
        }
    }
}

fn read_toml(path: impl AsRef<std::path::Path>) -> Option<Config> {
    let text = std::fs::read_to_string(path.as_ref()).ok()?;
    toml::from_str(&text).ok()
}

fn parse_bool(s: &str) -> bool {
    matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}
