//! Layer 2: diff capcheck's quirks DB against lamboot-core's
//! `firmware_quirks` table. The lamboot-core registry lives in
//! `~/lamboot-dev/src/firmware_quirks.rs` (compiled into the bootloader).
//! capcheck cannot directly read the bootloader; this module reads a
//! JSON manifest emitted from the bootloader build (path is
//! `/usr/share/lamboot/firmware-quirks.json` after a normal package install)
//! and compares it to the compiled-in capcheck DB.

use std::path::PathBuf;

use serde::Serialize;

use crate::ctx::Context;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Diff {
    /// IDs present in capcheck's DB but not in lamboot-core
    pub capcheck_only: Vec<String>,
    /// IDs present in lamboot-core but not in capcheck's DB
    pub lamboot_only: Vec<String>,
    /// Mirror status overall
    pub mirror_present: bool,
    /// Path that was checked for the lamboot-core manifest
    pub manifest_path: String,
}

const DEFAULT_MANIFEST_PATHS: &[&str] = &[
    "/usr/share/lamboot/firmware-quirks.json",
    "/usr/local/share/lamboot/firmware-quirks.json",
    "/var/lib/lamboot/firmware-quirks.json",
];

pub fn diff_against_core(ctx: &Context) -> Diff {
    let mut diff = Diff::default();

    let lamboot_ids: std::collections::BTreeSet<String> = {
        let mut found: Option<(PathBuf, String)> = None;
        for p in DEFAULT_MANIFEST_PATHS {
            let full = ctx.path(p);
            if full.exists()
                && let Ok(s) = std::fs::read_to_string(&full)
            {
                found = Some((full, s));
                break;
            }
        }
        if let Some((path, text)) = found {
            diff.manifest_path = path.display().to_string();
            diff.mirror_present = true;
            parse_lamboot_manifest(&text)
        } else {
            diff.manifest_path = "(none found)".into();
            Default::default()
        }
    };

    let capcheck_ids: std::collections::BTreeSet<String> = crate::quirks::quirks_db()
        .all()
        .iter()
        .map(|q| q.id.clone())
        .collect();

    diff.capcheck_only = capcheck_ids.difference(&lamboot_ids).cloned().collect();
    diff.lamboot_only = lamboot_ids.difference(&capcheck_ids).cloned().collect();
    diff
}

fn parse_lamboot_manifest(text: &str) -> std::collections::BTreeSet<String> {
    let v: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(_) => return Default::default(),
    };
    let mut out = std::collections::BTreeSet::new();
    if let Some(arr) = v.get("quirks").and_then(|x| x.as_array()) {
        for entry in arr {
            if let Some(id) = entry.get("id").and_then(|s| s.as_str()) {
                out.insert(id.to_string());
            }
        }
    }
    out
}
