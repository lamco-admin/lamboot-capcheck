//! TOML schema for quirk records - `quirks.d/*.toml`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Quirk {
    pub id: String,
    pub schema_version: u32,
    pub severity: String,
    #[serde(rename = "match")]
    pub matchspec: MatchSpec,
    pub summary: Summary,
    #[serde(default)]
    pub details: Details,
    #[serde(default)]
    pub impact: Impact,
    pub remediation: Remediation,
    #[serde(default)]
    pub sources: Sources,
    #[serde(default)]
    pub verification: Verification,
    #[serde(default)]
    pub doc_url: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MatchSpec {
    pub dmi_sys_vendor: Option<String>,
    pub dmi_product_name_pattern: Option<String>,
    pub bios_vendor_pattern: Option<String>,
    pub bios_version_range: Option<String>,
    pub bios_version_min: Option<String>,
    pub bios_version_max: Option<String>,
    pub firmware_after_date: Option<String>,
    pub firmware_before_date: Option<String>,
    pub cpu_vendor_pattern: Option<String>,
    pub hypervisor: Option<String>,
    /// Substring required in /proc/cmdline (e.g. "root=ZFS=")
    pub cmdline_contains: Option<String>,
    /// Quirk only matches if at least one shim binary on the ESP has
    /// `Vendor Version: <vendor>=<version>` matching this pattern. Used to
    /// gate version-specific shim quirks so they don't always match.
    pub shim_binary_version_pattern: Option<String>,
    /// If true, the quirk DOES NOT match by DMI alone - at least one of the
    /// runtime gates (cmdline_contains, shim_binary_version_pattern,
    /// hypervisor=...) must be set AND pass for the quirk to match. This
    /// closes the "empty `[match]` block matches everything" loophole.
    #[serde(default)]
    pub require_runtime_signal: bool,
    /// Quirk only matches if the named domain check exists in the report
    /// AND its status is in this list. Format: "domain/check.name".
    /// Used to gate quirks behind a verified probe result.
    #[serde(default)]
    pub requires_check_status: Vec<CheckStatusGate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckStatusGate {
    pub check: String,
    /// Status values that satisfy the gate (e.g. ["warn", "fail"]).
    pub status_in: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Summary {
    pub title: String,
    pub one_line: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Details {
    #[serde(default)]
    pub narrative: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Impact {
    #[serde(default)]
    pub bootloader_affected: Vec<String>,
    #[serde(default)]
    pub boot_phases_affected: Vec<String>,
    #[serde(default)]
    pub user_visible_symptom: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Remediation {
    #[serde(default)]
    pub workaround: String,
    #[serde(default)]
    pub manual_mitigation: String,
    #[serde(default)]
    pub permanent_fix: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Sources {
    #[serde(default)]
    pub issue_tracker: String,
    #[serde(default)]
    pub ml_post: String,
    #[serde(default)]
    pub vendor_advisory: String,
    #[serde(default)]
    pub cve: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Verification {
    #[serde(default)]
    pub discovery_signal: String,
    #[serde(default)]
    pub verification_method: String,
}
