//! Snapshot bundle creation per SDS-8 §16.
//!
//! A snapshot copies the set of input paths capcheck reads from
//! `/sys`, `/proc`, and EFI variables into a normalized directory layout
//! that `Context::from_offline_bundle()` can later read as if it were `/`.
//!
//! Files that don't exist on the running system are silently skipped.
//! Files that exist but can't be read (EPERM on efivars without
//! CAP_SYS_ADMIN) are recorded in `manifest.json` with an `error` field.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::ctx::Context;
use crate::error::CapcheckError;

const SNAPSHOT_VERSION: u32 = 1;

/// Capture inputs to a bundle directory.
pub fn capture(ctx: &Context, bundle_dir: impl AsRef<Path>) -> Result<()> {
    let bundle = bundle_dir.as_ref();
    fs::create_dir_all(bundle).map_err(|source| CapcheckError::Io {
        path: bundle.to_path_buf(),
        source,
    })?;

    let mut manifest = Manifest {
        snapshot_version: SNAPSHOT_VERSION,
        capcheck_version: env!("CARGO_PKG_VERSION").to_string(),
        captured_at: chrono::Utc::now(),
        host_release: ctx.read_trim("/proc/sys/kernel/osrelease").ok(),
        host_uuid: ctx.read_trim("/sys/class/dmi/id/product_uuid").ok(),
        files: Vec::new(),
    };

    for path in CAPTURE_PATHS {
        match capture_one(ctx, bundle, path) {
            CaptureOutcome::Captured { bytes } => manifest.files.push(FileEntry {
                path: path.to_string(),
                kind: "file".to_string(),
                bytes: Some(bytes),
                error: None,
            }),
            CaptureOutcome::Skipped => {}
            CaptureOutcome::Errored { err } => manifest.files.push(FileEntry {
                path: path.to_string(),
                kind: "file".to_string(),
                bytes: None,
                error: Some(err),
            }),
            CaptureOutcome::Directory { entries } => manifest.files.push(FileEntry {
                path: path.to_string(),
                kind: format!("dir ({} entries)", entries),
                bytes: None,
                error: None,
            }),
        }
    }

    let manifest_path = bundle.join("manifest.json");
    let mut f = fs::File::create(&manifest_path).map_err(|source| CapcheckError::Io {
        path: manifest_path.clone(),
        source,
    })?;
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| CapcheckError::Internal {
        detail: e.to_string(),
    })?;
    f.write_all(text.as_bytes())
        .map_err(|source| CapcheckError::Io {
            path: manifest_path,
            source,
        })?;
    Ok(())
}

enum CaptureOutcome {
    Captured { bytes: u64 },
    Directory { entries: usize },
    Skipped,
    Errored { err: String },
}

fn capture_one(ctx: &Context, bundle: &Path, rel: &str) -> CaptureOutcome {
    let src = ctx.path(rel);
    if !src.exists() {
        return CaptureOutcome::Skipped;
    }
    let dst = bundle.join(rel.trim_start_matches('/'));
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    if let Err(e) = fs::create_dir_all(parent) {
        return CaptureOutcome::Errored {
            err: format!("mkdir {}: {}", parent.display(), e),
        };
    }
    if src.is_dir() {
        let mut count = 0usize;
        match fs::read_dir(&src) {
            Ok(rd) => {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    let sub_src = entry.path();
                    let sub_dst = dst.join(&name);
                    if let Ok(meta) = entry.metadata()
                        && meta.is_file()
                    {
                        if let Ok(bytes) = fs::read(&sub_src) {
                            if let Err(e) = fs::write(&sub_dst, &bytes) {
                                return CaptureOutcome::Errored {
                                    err: format!("write {}: {}", sub_dst.display(), e),
                                };
                            }
                            count += 1;
                        } else {
                            // best-effort: skip unreadable files
                        }
                    }
                }
            }
            Err(e) => {
                return CaptureOutcome::Errored {
                    err: format!("read_dir {}: {}", src.display(), e),
                };
            }
        }
        CaptureOutcome::Directory { entries: count }
    } else {
        match fs::read(&src) {
            Ok(bytes) => {
                let n = bytes.len() as u64;
                if let Err(e) = fs::write(&dst, &bytes) {
                    return CaptureOutcome::Errored {
                        err: format!("write {}: {}", dst.display(), e),
                    };
                }
                CaptureOutcome::Captured { bytes: n }
            }
            Err(e) => CaptureOutcome::Errored {
                err: format!("read {}: {}", src.display(), e),
            },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    snapshot_version: u32,
    capcheck_version: String,
    captured_at: chrono::DateTime<chrono::Utc>,
    host_release: Option<String>,
    host_uuid: Option<String>,
    files: Vec<FileEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FileEntry {
    path: String,
    kind: String,
    bytes: Option<u64>,
    error: Option<String>,
}

const CAPTURE_PATHS: &[&str] = &[
    // DMI identity
    "/sys/class/dmi/id/sys_vendor",
    "/sys/class/dmi/id/product_name",
    "/sys/class/dmi/id/product_serial",
    "/sys/class/dmi/id/product_uuid",
    "/sys/class/dmi/id/bios_vendor",
    "/sys/class/dmi/id/bios_version",
    "/sys/class/dmi/id/bios_date",
    "/sys/class/dmi/id/board_name",
    "/sys/class/dmi/id/board_vendor",
    "/sys/class/dmi/id/chassis_type",
    // Firmware mode
    "/sys/firmware/efi",
    "/sys/firmware/efi/systab",
    "/sys/firmware/efi/efivars",
    "/sys/firmware/acpi/tables",
    // CPU
    "/proc/cpuinfo",
    // Kernel
    "/proc/sys/kernel/osrelease",
    "/proc/sys/kernel/hostname",
    "/proc/cmdline",
    "/proc/version",
    // Network
    "/sys/class/net",
    // Storage
    "/proc/partitions",
    "/proc/mounts",
    "/sys/block",
    // TPM (read-only sysfs)
    "/sys/class/tpm",
    // Hypervisor hint
    "/sys/hypervisor",
];

pub fn snapshot_capture_paths() -> &'static [&'static str] {
    CAPTURE_PATHS
}

/// Convenience for `Vec<PathBuf>`.
pub fn capture_paths_pathbufs() -> Vec<PathBuf> {
    CAPTURE_PATHS.iter().map(PathBuf::from).collect()
}
