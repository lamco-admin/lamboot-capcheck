//! Verification probe: bls_entries_parseable.
//!
//! Boot Loader Specification (BLS) entries live in `<ESP>/loader/entries/*.conf`
//! and use a minimal key=value format. This probe parses every entry,
//! checking required keys (title, linux), referenced kernel + initrd paths,
//! and returns a structured pass/warn/fail per entry.

use serde::Serialize;

use crate::ctx::Context;
use crate::report::{CheckResult, Status};

#[derive(Debug, Serialize)]
pub struct BlsEntry {
    pub path: String,
    pub title: Option<String>,
    pub linux: Option<String>,
    pub initrd: Vec<String>,
    pub linux_exists: bool,
    pub initrd_all_exist: bool,
    pub status: String,
    pub errors: Vec<String>,
}

pub fn run(ctx: &Context) -> CheckResult {
    let candidates = find_esp_loader_dirs(ctx);
    if candidates.is_empty() {
        return CheckResult::skip(
            "boot-mode.bls-entries-parseable",
            "No ESP loader/entries directory found",
        );
    }
    let mut entries = Vec::new();
    let mut any_fail = false;
    let mut any_warn = false;

    for dir in &candidates {
        let Ok(rd) = std::fs::read_dir(ctx.path(dir)) else {
            continue;
        };
        for f in rd.flatten() {
            let path = f.path();
            if path.extension().and_then(|s| s.to_str()) != Some("conf") {
                continue;
            }
            let parsed = parse_entry(ctx, &path);
            if parsed.status == "fail" {
                any_fail = true;
            } else if parsed.status == "warn" {
                any_warn = true;
            }
            entries.push(parsed);
        }
    }

    let status = if any_fail {
        Status::Fail
    } else if any_warn {
        Status::Warn
    } else {
        Status::Pass
    };
    let human = format!(
        "{} BLS entries parsed; {} ok, {} warn, {} fail",
        entries.len(),
        entries.iter().filter(|e| e.status == "ok").count(),
        entries.iter().filter(|e| e.status == "warn").count(),
        entries.iter().filter(|e| e.status == "fail").count()
    );
    let mut res = match status {
        Status::Pass => CheckResult::pass("boot-mode.bls-entries-parseable", human),
        Status::Warn => CheckResult::warn("boot-mode.bls-entries-parseable", human),
        _ => CheckResult::fail("boot-mode.bls-entries-parseable", human),
    };
    res = res.with_verification(serde_json::json!({ "entries": entries }));
    res
}

fn parse_entry(ctx: &Context, path: &std::path::Path) -> BlsEntry {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut title = None;
    let mut linux = None;
    let mut initrd = Vec::new();
    let mut errors = Vec::new();

    // Split-paths helper: BLS spec allows multiple initrd paths
    // whitespace-separated on a single `initrd` line, and Fedora
    // post-processes entries with grub variable refs like `$tuned_initrd`.
    // Drop tokens that look like grub variable expansions.
    let split_paths = |v: &str| -> Vec<String> {
        v.split_whitespace()
            .filter(|t| !t.starts_with('$'))
            .map(String::from)
            .collect()
    };

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = match line.split_once(char::is_whitespace) {
            Some(p) => p,
            None => continue,
        };
        let v = v.trim();
        match k {
            "title" => title = Some(v.to_string()),
            "linux" => {
                // The linux key takes a single path; ignore any trailing
                // grub variables on the same line.
                linux = split_paths(v).into_iter().next();
            }
            "initrd" => {
                // BLS allows multiple paths per initrd line OR a repeated key.
                for p in split_paths(v) {
                    initrd.push(p);
                }
            }
            _ => {}
        }
    }
    if title.is_none() {
        errors.push("missing `title` key".into());
    }
    if linux.is_none() {
        errors.push("missing `linux` key".into());
    }

    // Resolve linux + initrd. Strict BLS spec says paths are ESP-root-relative,
    // but real-world installations (openSUSE, some Fedora layouts) use
    // boot-partition-relative paths instead. Accept either:
    //   1. <ESP_ROOT>/<relpath> — strict BLS
    //   2. <target_root>/<relpath> — filesystem-absolute (boot partition mounted at /)
    let esp_root = path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .map_or_else(|| ctx.path("/boot/efi"), std::path::Path::to_path_buf);

    let resolve_exists = |rel: &str| -> bool {
        let stripped = rel.trim_start_matches('/');
        esp_root.join(stripped).exists() || ctx.path(rel).exists()
    };

    let linux_exists = linux.as_deref().is_some_and(resolve_exists);
    let initrd_all_exist = !initrd.is_empty() && initrd.iter().all(|p| resolve_exists(p));

    let status = if errors.is_empty() && linux_exists && (initrd.is_empty() || initrd_all_exist) {
        "ok"
    } else if !errors.is_empty() {
        "fail"
    } else {
        "warn"
    };

    BlsEntry {
        path: path.display().to_string(),
        title,
        linux,
        initrd,
        linux_exists,
        initrd_all_exist,
        status: status.into(),
        errors,
    }
}

fn find_esp_loader_dirs(ctx: &Context) -> Vec<String> {
    let candidates = [
        "/boot/efi/loader/entries",
        "/boot/loader/entries",
        "/efi/loader/entries",
    ];
    candidates
        .iter()
        .filter(|p| ctx.exists(p))
        .map(|s| (*s).to_string())
        .collect()
}
