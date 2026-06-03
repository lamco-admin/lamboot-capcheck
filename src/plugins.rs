//! Subprocess plugin discovery + execution per SDS-8 §14.
//!
//! A plugin is an executable file in a configured plugin directory
//! whose name starts with `capcheck-`. The discovery contract is:
//!
//!   - `<plugin> --describe`  → JSON manifest (name, version, summary, claims)
//!   - `<plugin> --capcheck-schema-version` → integer (must be 1)
//!   - `<plugin> --run` (with capcheck context JSON on stdin) → JSON results
//!
//! capcheck collects manifests at startup and executes plugins serially
//! during the `plugins --exec` invocation. Failures degrade gracefully:
//! a non-zero exit or invalid JSON produces a Status::Error result rather
//! than crashing the main run.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::error::CapcheckError;

/// Default search directories. /etc and /usr/lib are system-wide; XDG is per-user.
pub fn default_plugin_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![
        PathBuf::from("/etc/lamboot-capcheck/plugins"),
        PathBuf::from("/usr/lib/lamboot-capcheck/plugins"),
        PathBuf::from("/usr/local/lib/lamboot-capcheck/plugins"),
    ];
    let xdg = std::env::var("XDG_DATA_HOME")
        .ok()
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("HOME")
                .ok()
                .map(|h| PathBuf::from(h).join(".local/share"))
        });
    if let Some(b) = xdg {
        dirs.push(b.join("lamboot-capcheck/plugins"));
    }
    dirs
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub summary: String,
    #[serde(default)]
    pub claims: Vec<String>,
    #[serde(default)]
    pub capcheck_schema_version: u32,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPlugin {
    pub path: PathBuf,
    pub manifest: PluginManifest,
}

/// Walk `dirs` and collect plugins. Plugins whose `--describe` invocation
/// fails or returns invalid JSON are silently skipped — they will appear
/// in `errors`.
pub fn discover(dirs: &[PathBuf]) -> (Vec<DiscoveredPlugin>, BTreeMap<PathBuf, String>) {
    let mut found = Vec::new();
    let mut errors = BTreeMap::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(d) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("capcheck-") {
                continue;
            }
            // Must be executable.
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if meta.permissions().mode() & 0o111 == 0 {
                    continue;
                }
            }
            let _ = meta;
            match describe(&path) {
                Ok(m) => found.push(DiscoveredPlugin {
                    path: path.clone(),
                    manifest: m,
                }),
                Err(e) => {
                    errors.insert(path.clone(), e.to_string());
                }
            }
        }
    }
    (found, errors)
}

fn describe(path: &Path) -> Result<PluginManifest> {
    let out = Command::new(path)
        .arg("--describe")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|source| CapcheckError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !out.status.success() {
        return Err(CapcheckError::Internal {
            detail: format!(
                "plugin {} --describe exited {}: {}",
                path.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ),
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str::<PluginManifest>(&text).map_err(|e| CapcheckError::Internal {
        detail: format!("plugin {} --describe invalid JSON: {}", path.display(), e),
    })
}

/// Run a plugin in `--run` mode. The plugin's stdout is parsed as JSON;
/// stderr is captured into the error path on non-zero exit.
pub fn execute(path: &Path, stdin_json: &str) -> Result<serde_json::Value> {
    use std::io::Write;

    let mut child = Command::new(path)
        .arg("--run")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| CapcheckError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = stdin.write_all(stdin_json.as_bytes());
    }
    let out = child
        .wait_with_output()
        .map_err(|source| CapcheckError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if !out.status.success() {
        return Err(CapcheckError::Internal {
            detail: format!(
                "plugin {} --run exited {}: {}",
                path.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ),
        });
    }
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str::<serde_json::Value>(&text).map_err(|e| CapcheckError::Internal {
        detail: format!("plugin {} --run invalid JSON: {}", path.display(), e),
    })
}
