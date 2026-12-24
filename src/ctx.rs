//! `SystemContext` - root abstraction over read inputs.
//!
//! Every domain reads from a `Context` instead of hardcoded paths so the
//! same code works against the running system OR against a captured
//! offline bundle. Bundle mode is what makes fixture-based
//! testing pleasant.

use std::path::{Path, PathBuf};

use crate::Result;
use crate::report::{BootMode, SystemSummary};

/// Public alias - exported via the crate root.
pub type Context = SystemContext;

#[derive(Debug, Clone)]
pub struct SystemContext {
    /// The filesystem root that domain code should read from. For the
    /// running system, this is `/`. For an offline bundle, it's the path
    /// to the bundle's root.
    pub target_root: PathBuf,
    /// Distinguishes runtime probes (e.g. write a UEFI variable) from
    /// read-only inspection. Offline bundles don't support runtime probes.
    pub mode: ContextMode,
    /// Whether `--invasive` opt-in was given. Required for nvram_round_trip.
    pub invasive: bool,
    /// Per-probe timeout.
    pub timeout: std::time::Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextMode {
    /// Running system; runtime probes available.
    Running,
    /// Offline bundle; only data captured at snapshot time available.
    Offline,
}

/// Type tag for offline bundle paths.
#[derive(Debug, Clone)]
pub struct OfflineBundle(pub PathBuf);

/// Type tag for explicit target-root override.
#[derive(Debug, Clone)]
pub struct TargetRoot(pub PathBuf);

/// A missing or non-directory root would make every check skip or pass on an
/// empty tree, so a typo in the path looked like a clean machine.
fn require_directory(path: &Path, what: &str) -> Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    Err(crate::error::CapcheckError::InputUnavailable {
        what: format!("{what} {} is not a directory", path.display()),
    })
}

impl SystemContext {
    /// Default context: read from `/` on the running system.
    pub fn from_running_system() -> Result<Self> {
        Ok(Self {
            target_root: PathBuf::from("/"),
            mode: ContextMode::Running,
            invasive: false,
            timeout: std::time::Duration::from_secs(30),
        })
    }

    /// Read inputs from an offline bundle directory.
    pub fn from_offline_bundle(bundle: impl AsRef<Path>) -> Result<Self> {
        require_directory(bundle.as_ref(), "offline bundle")?;
        Ok(Self {
            target_root: bundle.as_ref().to_path_buf(),
            mode: ContextMode::Offline,
            invasive: false,
            timeout: std::time::Duration::from_secs(30),
        })
    }

    /// Treat an arbitrary mounted path as if it were /.
    pub fn from_target_root(root: impl AsRef<Path>) -> Result<Self> {
        require_directory(root.as_ref(), "target root")?;
        Ok(Self {
            target_root: root.as_ref().to_path_buf(),
            mode: ContextMode::Offline,
            invasive: false,
            timeout: std::time::Duration::from_secs(30),
        })
    }

    /// Resolve a logical-root-relative path to an absolute path under the
    /// context's target_root. Used by every domain that reads sysfs / proc.
    ///
    /// Path arg may start with or without a leading `/`; the result is
    /// always rooted at `target_root`.
    pub fn path(&self, rel: impl AsRef<Path>) -> PathBuf {
        let rel = rel.as_ref();
        let stripped = rel.strip_prefix("/").unwrap_or(rel);
        self.target_root.join(stripped)
    }

    /// Read a sysfs / procfs file with proper error wrapping.
    pub fn read_to_string(&self, rel: impl AsRef<Path>) -> Result<String> {
        let path = self.path(rel);
        std::fs::read_to_string(&path)
            .map_err(|source| crate::error::CapcheckError::Io { path, source })
    }

    /// Read a sysfs / procfs file as bytes.
    pub fn read_bytes(&self, rel: impl AsRef<Path>) -> Result<Vec<u8>> {
        let path = self.path(rel);
        std::fs::read(&path).map_err(|source| crate::error::CapcheckError::Io { path, source })
    }

    /// Test for path existence under target_root.
    pub fn exists(&self, rel: impl AsRef<Path>) -> bool {
        self.path(rel).exists()
    }

    /// Whether `rel` exists but this process isn't allowed to look at it (or,
    /// for a directory, to list it). `exists` is false in that case too, so a
    /// check that reports "not found" must ask this first: An unprivileged run
    /// can't open the ESP or `/sys/firmware/acpi/tables`, and saying they're
    /// missing sends the reader to fix the wrong thing.
    pub(crate) fn denied(&self, rel: impl AsRef<Path>) -> bool {
        let path = self.path(rel);
        let blocked = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
        match std::fs::metadata(&path) {
            Err(e) => blocked(&e),
            Ok(meta) if meta.is_dir() => std::fs::read_dir(&path).is_err_and(|e| blocked(&e)),
            Ok(_) => false,
        }
    }

    /// Read a single-line trim'd value (the sysfs convention).
    pub fn read_trim(&self, rel: impl AsRef<Path>) -> Result<String> {
        self.read_to_string(rel).map(|s| s.trim().to_string())
    }

    /// Read /etc/os-release ID. Returns None if file missing or no ID key.
    pub fn os_release_id(&self) -> Option<String> {
        os_release_field(self, "ID")
    }

    /// Read /etc/os-release ID_LIKE list. Empty when absent.
    pub fn os_release_id_like(&self) -> Vec<String> {
        os_release_field(self, "ID_LIKE")
            .map(|s| s.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default()
    }

    /// Read /etc/os-release VERSION_CODENAME.
    pub fn os_release_codename(&self) -> Option<String> {
        os_release_field(self, "VERSION_CODENAME")
    }

    /// Convenience: check if the current distro is or descends from one of
    /// the given IDs. e.g. `is_distro_family(&["debian"])` returns true on
    /// Debian, Ubuntu, Pop!_OS, etc. (Ubuntu has ID_LIKE=debian.)
    pub fn is_distro_family(&self, ids: &[&str]) -> bool {
        let want: std::collections::HashSet<&&str> = ids.iter().collect();
        if let Some(id) = self.os_release_id()
            && want.contains(&id.as_str())
        {
            return true;
        }
        for parent in self.os_release_id_like() {
            if want.contains(&parent.as_str()) {
                return true;
            }
        }
        false
    }

    /// Build the system summary from the cheapest possible reads. Domains
    /// then enrich it; this is just the at-a-glance header for reports.
    pub fn system_summary(&self) -> SystemSummary {
        let read_dmi = |field: &str| -> Option<String> {
            self.read_trim(format!("/sys/class/dmi/id/{}", field)).ok()
        };
        let boot_mode = if self.exists("/sys/firmware/efi") {
            BootMode::Uefi
        } else if self.path("/sys/firmware").exists() {
            BootMode::Bios
        } else {
            // Offline bundle with no firmware tree captured
            BootMode::Unknown
        };
        let kernel_release = self.read_trim("/proc/sys/kernel/osrelease").ok();
        let hostname = self.read_trim("/proc/sys/kernel/hostname").ok();
        let host_uuid = read_dmi("product_uuid");
        let hypervisor = detect_hypervisor(self);
        SystemSummary {
            manufacturer: read_dmi("sys_vendor"),
            product: read_dmi("product_name"),
            bios_vendor: read_dmi("bios_vendor"),
            bios_version: read_dmi("bios_version"),
            bios_date: read_dmi("bios_date"),
            hostname,
            host_uuid,
            boot_mode,
            hypervisor,
            kernel_release,
            os_release_id: self.os_release_id(),
            os_release_id_like: self.os_release_id_like(),
            os_release_codename: self.os_release_codename(),
        }
    }
}

fn os_release_field(ctx: &SystemContext, key: &str) -> Option<String> {
    let text = ctx.read_to_string("/etc/os-release").ok()?;
    for line in text.lines() {
        let line = line.trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k != key {
            continue;
        }
        // Strip surrounding quotes if present.
        let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
        if v.is_empty() {
            return None;
        }
        return Some(v);
    }
    None
}

fn detect_hypervisor(ctx: &SystemContext) -> Option<String> {
    // /sys/hypervisor/type covers Xen explicitly; KVM/VMware/Hyper-V leave
    // CPUID-leaf signatures the kernel exposes via /sys.
    if let Ok(t) = ctx.read_trim("/sys/hypervisor/type")
        && !t.is_empty()
    {
        return Some(t);
    }
    // systemd's virtualization detection result
    if let Ok(t) = ctx.read_trim("/sys/devices/virtual/dmi/id/sys_vendor") {
        let lower = t.to_ascii_lowercase();
        if lower.contains("qemu") {
            return Some("kvm-qemu".into());
        }
        if lower.contains("vmware") {
            return Some("vmware".into());
        }
        if lower.contains("microsoft") {
            return Some("hyper-v".into());
        }
        if lower.contains("xen") {
            return Some("xen".into());
        }
    }
    None
}
