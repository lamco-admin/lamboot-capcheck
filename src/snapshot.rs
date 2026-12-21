//! Snapshot bundle creation
//!
//! A snapshot copies the set of input paths capcheck reads from
//! `/sys`, `/proc`, and EFI variables into a normalized directory layout
//! that `Context::from_offline_bundle()` can later read as if it were `/`.
//!
//! Directories are never copied wholesale. Each one has an explicit allow
//! list of the entries the checks read, because the same directories also hold
//! the Windows product key (the ACPI `MSDM` table), vendor EFI variables and
//! other data nobody asked to collect. The bundle directory is created
//! mode 0700 and its files 0600: it still holds the serial number, UUID, host
//! name, MAC addresses and kernel command line of the machine.
//!
//! Files that don't exist on the running system are silently skipped.
//! Files that exist but can't be read (EPERM on efivars without
//! CAP_SYS_ADMIN) are recorded in `manifest.json` with an `error` field.
//! A bundle that can't be written is an error.

use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::ctx::Context;
use crate::error::CapcheckError;

const SNAPSHOT_VERSION: u32 = 1;

/// Largest single input copied. The biggest real one is a signature database
/// of a few hundred kilobytes.
const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Most entries taken from one directory.
const MAX_DIR_ENTRIES: usize = 4096;

/// How one captured path is copied.
enum Rule {
    /// A single file.
    File,
    /// An empty directory, so the checks see that it exists.
    Marker,
    /// The regular files directly inside whose names pass the filter.
    Files(fn(&str) -> bool),
    /// Each subdirectory that passes the filter, with only the named files
    /// and, for `link`, the final name of one symlink.
    Children {
        accept: fn(&str) -> bool,
        files: &'static [&'static str],
        link: Option<&'static str>,
    },
}

fn rule_for(path: &str) -> Rule {
    match path {
        "/sys/firmware/efi" => Rule::Marker,
        "/sys/firmware/efi/efivars" => Rule::Files(efivar_is_read),
        "/sys/firmware/acpi/tables" => Rule::Files(acpi_table_is_read),
        "/sys/hypervisor" => Rule::Files(|name| name == "type"),
        "/sys/class/net" => Rule::Children {
            accept: |name| name != "lo",
            files: &["type", "address", "operstate", "speed"],
            link: Some("device/driver"),
        },
        "/sys/class/tpm" => Rule::Children {
            accept: |_| true,
            files: &["tpm_version_major"],
            link: None,
        },
        "/sys/block" => Rule::Children {
            accept: |_| true,
            files: &[],
            link: None,
        },
        _ => Rule::File,
    }
}

const GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
const IMAGE_SECURITY_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";
const SHIM_GUID: &str = "605dab50-e046-4300-abb6-3dd810dd8b23";

/// The EFI variables the checks read. Vendor variables and everything else in
/// efivarfs stay out of the bundle.
fn efivar_is_read(file_name: &str) -> bool {
    let Some((name, guid)) = file_name
        .len()
        .checked_sub(37)
        .filter(|&at| file_name.is_char_boundary(at))
        .and_then(|at| {
            file_name[at..]
                .strip_prefix('-')
                .map(|g| (&file_name[..at], g))
        })
    else {
        return false;
    };
    let guid = guid.to_ascii_lowercase();
    match guid.as_str() {
        GLOBAL_GUID => {
            matches!(
                name,
                "PK" | "KEK"
                    | "SecureBoot"
                    | "SetupMode"
                    | "AuditMode"
                    | "DeployedMode"
                    | "BootCurrent"
                    | "BootOrder"
            ) || name
                .strip_prefix("Boot")
                .is_some_and(|n| n.len() == 4 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        IMAGE_SECURITY_GUID => matches!(name, "db" | "dbx" | "dbt" | "dbr"),
        SHIM_GUID => matches!(
            name,
            "MokList"
                | "MokListRT"
                | "MokListX"
                | "MokListXRT"
                | "MokListTrusted"
                | "MokListTrustedRT"
                | "SbatLevelRT"
        ),
        _ => false,
    }
}

/// The ACPI tables the checks parse or checksum. `MSDM` (the Windows product
/// key), `SLIC` and the OEM-specific tables stay out of the bundle.
fn acpi_table_is_read(name: &str) -> bool {
    matches!(
        name,
        "APIC" | "DMAR" | "DSDT" | "FACP" | "FACS" | "HPET" | "IVRS" | "MCFG" | "TPM2"
    ) || name
        .strip_prefix("SSDT")
        .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
}

fn safe_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/')
}

/// Capture inputs to a bundle directory.
pub fn capture(ctx: &Context, bundle_dir: impl AsRef<Path>) -> Result<()> {
    let bundle = bundle_dir.as_ref();
    make_private_dir(bundle)?;
    fs::set_permissions(bundle, fs::Permissions::from_mode(0o700)).map_err(|source| {
        CapcheckError::Io {
            path: bundle.to_path_buf(),
            source,
        }
    })?;

    let mut manifest = Manifest {
        snapshot_version: SNAPSHOT_VERSION,
        capcheck_version: env!("CARGO_PKG_VERSION").to_string(),
        captured_at: chrono::Utc::now(),
        host_release: ctx.read_trim("/proc/sys/kernel/osrelease").ok(),
        host_uuid: ctx.read_trim("/sys/class/dmi/id/product_uuid").ok(),
        files: Vec::new(),
    };

    let mut captured = 0usize;
    for path in CAPTURE_PATHS {
        let src = ctx.path(path);
        if !src.exists() {
            continue;
        }
        let dst = bundle.join(path.trim_start_matches('/'));
        let rule = rule_for(path);
        let mut copier = Copier::default();
        copy_rule(&rule, &src, &dst, &mut copier)?;
        captured += copier.copied;
        manifest
            .files
            .extend(copier.entries(path, matches!(rule, Rule::File)));
    }

    let manifest_path = bundle.join("manifest.json");
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| CapcheckError::Internal {
        detail: e.to_string(),
    })?;
    write_private_file(&manifest_path, text.as_bytes())?;

    if captured == 0 {
        return Err(CapcheckError::InputUnavailable {
            what: "any readable input to capture".to_string(),
        });
    }
    Ok(())
}

fn io_error(path: &Path, source: std::io::Error) -> CapcheckError {
    CapcheckError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn make_private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| io_error(dir, e))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| io_error(path, e))?;
    file.write_all(bytes).map_err(|e| io_error(path, e))
}

/// What one captured path produced: the bytes copied from regular files, and
/// the sources that couldn't be read.
#[derive(Default)]
struct Copier {
    copied: usize,
    bytes: u64,
    unreadable: Vec<(PathBuf, String)>,
}

impl Copier {
    fn entries(self, path: &str, is_file: bool) -> Vec<FileEntry> {
        let mut out = Vec::new();
        if !is_file || self.copied > 0 {
            out.push(FileEntry {
                path: path.to_string(),
                kind: if is_file {
                    "file".to_string()
                } else {
                    format!("dir ({} files)", self.copied)
                },
                bytes: Some(self.bytes),
                error: None,
            });
        }
        out.extend(self.unreadable.into_iter().map(|(src, err)| FileEntry {
            path: src.display().to_string(),
            kind: "file".to_string(),
            bytes: None,
            error: Some(err),
        }));
        out
    }

    fn copy_file(&mut self, src: &Path, dst: &Path) -> Result<()> {
        let mut bytes = Vec::new();
        let read =
            fs::File::open(src).and_then(|f| f.take(MAX_INPUT_BYTES).read_to_end(&mut bytes));
        match read {
            Ok(_) => {
                write_private_file(dst, &bytes)?;
                self.copied += 1;
                self.bytes += bytes.len() as u64;
            }
            Err(e) => self
                .unreadable
                .push((src.to_path_buf(), format!("read {}: {}", src.display(), e))),
        }
        Ok(())
    }
}

fn copy_rule(rule: &Rule, src: &Path, dst: &Path, copier: &mut Copier) -> Result<()> {
    match rule {
        Rule::File => {
            if let Some(parent) = dst.parent() {
                make_private_dir(parent)?;
            }
            copier.copy_file(src, dst)
        }
        Rule::Marker => make_private_dir(dst),
        Rule::Files(accept) => {
            make_private_dir(dst)?;
            let Ok(entries) = fs::read_dir(src) else {
                return Ok(());
            };
            for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if safe_name(&name) && accept(&name) && entry.file_type().is_ok_and(|t| t.is_file())
                {
                    copier.copy_file(&entry.path(), &dst.join(&name))?;
                }
            }
            Ok(())
        }
        Rule::Children {
            accept,
            files,
            link,
        } => {
            make_private_dir(dst)?;
            let Ok(entries) = fs::read_dir(src) else {
                return Ok(());
            };
            for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
                let name = entry.file_name().to_string_lossy().into_owned();
                // Class directories hold symlinks to the real device
                // directories, so follow the link to learn the kind.
                if !safe_name(&name)
                    || !accept(&name)
                    || !fs::metadata(entry.path()).is_ok_and(|m| m.is_dir())
                {
                    continue;
                }
                let child_dst = dst.join(&name);
                make_private_dir(&child_dst)?;
                for file in *files {
                    let file_src = entry.path().join(file);
                    if fs::symlink_metadata(&file_src).is_ok_and(|m| m.is_file()) {
                        copier.copy_file(&file_src, &child_dst.join(file))?;
                    }
                }
                if let Some(link) = link {
                    copy_link_name(&entry.path().join(link), &child_dst.join(link))?;
                }
            }
            Ok(())
        }
    }
}

/// Keep only the last path component of a symlink's target (the driver name),
/// so the bundle never carries a link that points outside itself.
fn copy_link_name(src: &Path, dst: &Path) -> Result<()> {
    let Some(name) = fs::read_link(src)
        .ok()
        .and_then(|target| target.file_name().map(std::path::PathBuf::from))
    else {
        return Ok(());
    };
    if let Some(parent) = dst.parent() {
        make_private_dir(parent)?;
    }
    std::os::unix::fs::symlink(&name, dst).map_err(|e| io_error(dst, e))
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
    "/sys/class/dmi/id/product_version",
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
    // Distribution identity
    "/etc/os-release",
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
