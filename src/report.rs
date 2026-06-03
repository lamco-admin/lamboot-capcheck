//! Core report data structures.
//!
//! These types are serde-derived and form the v1 JSON output schema
//! (per SDS-8 §20). Schema v1 is sacrosanct within the lamboot-tools 0.x
//! series: adding a field is a minor version bump; renaming, removing, or
//! changing semantics is a schema version bump (1 → 2).
//!
//! All `pub` fields are part of the schema contract — be deliberate.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// JSON output schema version. Bumps only on backward-incompatible changes.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

/// Top-level report — what the `audit` / `discover` / `verify` subcommands produce.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapcheckReport {
    /// JSON schema version. Consumers should reject reports with higher
    /// schema_version than they understand, OR accept and ignore unknown
    /// fields (forward-compat parsers do the latter).
    pub schema_version: u32,
    /// The capcheck binary version that produced this report.
    pub capcheck_version: String,
    /// The lamboot-tools umbrella version (matches capcheck_version in
    /// the umbrella-versioning regime).
    pub lamboot_tools_umbrella_version: String,
    /// When the report was produced (UTC).
    pub generated_at: DateTime<Utc>,
    /// Brief system identity for at-a-glance context.
    pub system: SystemSummary,
    /// Per-domain results, one entry per domain run.
    pub domains: Vec<DomainResult>,
    /// Quirk records that matched the running system.
    pub quirks_matched: Vec<QuirkMatchRecord>,
    /// Aggregate counts across all checks.
    pub summary: ReportSummary,
    /// The command-line that produced this report (e.g. "verify secure-boot").
    /// None when the library API was used directly.
    pub command: Option<String>,
}

/// Brief system identity. Detailed identity is the firmware-id domain's job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSummary {
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub bios_vendor: Option<String>,
    pub bios_version: Option<String>,
    pub bios_date: Option<String>,
    pub hostname: Option<String>,
    pub host_uuid: Option<String>,
    pub boot_mode: BootMode,
    pub hypervisor: Option<String>,
    pub kernel_release: Option<String>,
    /// /etc/os-release ID (e.g. "debian", "fedora", "arch"). None when unreadable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_release_id: Option<String>,
    /// /etc/os-release ID_LIKE (parent distros, e.g. ["debian"] for Ubuntu).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub os_release_id_like: Vec<String>,
    /// /etc/os-release VERSION_CODENAME (e.g. "trixie", "forky", "jammy").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_release_codename: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BootMode {
    Uefi,
    Bios,
    Unknown,
}

/// One domain's results — discovery + (optionally) verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainResult {
    pub name: DomainName,
    pub status: Status,
    /// All checks within this domain.
    pub checks: Vec<CheckResult>,
}

/// Stable identifier for each capability domain. Adding a variant is a minor
/// version bump; renaming or removing is a schema version bump.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum DomainName {
    FirmwareId,
    UefiRuntime,
    SecureBoot,
    ShimMok,
    Tpm,
    BootMode,
    StorageBoot,
    Acpi,
    CpuPlatform,
    NetworkBoot,
    Hypervisor,
    DmiQuirks,
}

impl DomainName {
    /// Canonical hyphen-kebab CLI name for this domain.
    pub fn as_cli_name(self) -> &'static str {
        match self {
            Self::FirmwareId => "firmware-id",
            Self::UefiRuntime => "uefi-runtime",
            Self::SecureBoot => "secure-boot",
            Self::ShimMok => "shim-mok",
            Self::Tpm => "tpm",
            Self::BootMode => "boot-mode",
            Self::StorageBoot => "storage-boot",
            Self::Acpi => "acpi",
            Self::CpuPlatform => "cpu-platform",
            Self::NetworkBoot => "network-boot",
            Self::Hypervisor => "hypervisor",
            Self::DmiQuirks => "dmi-quirks",
        }
    }

    pub fn from_cli_name(name: &str) -> Option<Self> {
        let v = [
            Self::FirmwareId,
            Self::UefiRuntime,
            Self::SecureBoot,
            Self::ShimMok,
            Self::Tpm,
            Self::BootMode,
            Self::StorageBoot,
            Self::Acpi,
            Self::CpuPlatform,
            Self::NetworkBoot,
            Self::Hypervisor,
            Self::DmiQuirks,
        ];
        v.into_iter().find(|d| d.as_cli_name() == name)
    }
}

impl std::fmt::Display for DomainName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_cli_name())
    }
}

/// One named check within a domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    /// Dot-suffixed name (e.g. "secure-boot.cert-chain").
    pub name: String,
    pub status: Status,
    pub severity: Severity,
    /// Discovery output: what the firmware claims.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub claim: Value,
    /// Verification output: what we actually proved. None if no probe ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<Value>,
    /// Evidence: paths read, raw bytes, etc., suitable for debugging.
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub evidence: Value,
    /// Remediation guidance for non-pass results — human-readable prose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    /// Machine-actionable remediation steps. Consumers like lamboot-doctor
    /// can auto-apply Risk::Safe actions; Risk::Moderate prompts; Risk::Destructive
    /// is print-only. Empty when no automated action applies.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<RemediationAction>,
    /// Quirk IDs that this check's results matched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quirk_refs: Vec<String>,
    /// Human-friendly one-line narrative.
    pub human: String,
}

/// Machine-actionable remediation step. Each variant carries enough
/// structure for a consumer (doctor, migrate, install) to decide whether
/// to auto-apply, prompt, or print-only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RemediationAction {
    /// Run a shell command. `argv[0]` is the program; subsequent are arguments.
    /// `requires_root=true` means consumer must escalate before execution.
    /// `idempotent=true` means re-running the same command is safe.
    /// `distro_id` if non-empty restricts execution to systems where
    /// /etc/os-release ID or ID_LIKE matches.
    RunCommand {
        summary: String,
        argv: Vec<String>,
        #[serde(default)]
        requires_root: bool,
        #[serde(default)]
        idempotent: bool,
        risk: Risk,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        distro_id: Vec<String>,
        /// Reboot needed to actually take effect (e.g. microcode update).
        #[serde(default)]
        reboot_required: bool,
    },
    /// Operator must edit a file. We don't auto-modify config — just hint.
    EditFile {
        summary: String,
        path: String,
        hint: String,
        risk: Risk,
    },
    /// Manual action with an URL for the operator.
    OpenUrl { summary: String, url: String },
    /// Enroll a MOK certificate. Consumer interprets per-distro.
    EnrollMok {
        summary: String,
        cert_path: String,
        risk: Risk,
    },
    /// System needs a reboot for a prior change to take effect.
    RebootRequired { summary: String },
    /// Operator must visit firmware setup (no automation possible).
    FirmwareSetup { summary: String, menu_path: String },
}

/// Risk classifier for `RemediationAction::RunCommand`. Consumers map
/// this to their own policy: lamboot-doctor's `--risk-limit safe` only
/// runs Safe; `moderate` runs Safe + Moderate; `destructive` runs all.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Idempotent, read-only or trivially-reversible. Examples: `update-grub`,
    /// `proxmox-boot-tool refresh`, package re-install of a signed bootloader.
    Safe,
    /// Modifies persistent state, may require operator awareness but does not
    /// risk data loss. Examples: package installs, MOK enrollment.
    Moderate,
    /// Irreversible without backup, or affects unrelated systems. Examples:
    /// repartitioning, NVRAM variable deletion, kernel cmdline changes.
    Destructive,
}

impl CheckResult {
    /// Convenience constructor for a pass-result with just a narrative.
    pub fn pass(name: impl Into<String>, human: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Status::Pass,
            severity: Severity::Info,
            claim: Value::Null,
            verification: None,
            evidence: Value::Null,
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: human.into(),
        }
    }

    pub fn skip(name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Status::Skip,
            severity: Severity::Info,
            claim: Value::Null,
            verification: None,
            evidence: Value::Null,
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: reason.into(),
        }
    }

    pub fn warn(name: impl Into<String>, human: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Status::Warn,
            severity: Severity::Warning,
            claim: Value::Null,
            verification: None,
            evidence: Value::Null,
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: human.into(),
        }
    }

    pub fn fail(name: impl Into<String>, human: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Status::Fail,
            severity: Severity::Error,
            claim: Value::Null,
            verification: None,
            evidence: Value::Null,
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: human.into(),
        }
    }

    pub fn error(name: impl Into<String>, human: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status: Status::Error,
            severity: Severity::Error,
            claim: Value::Null,
            verification: None,
            evidence: Value::Null,
            remediation: None,
            quirk_refs: Vec::new(),
            actions: Vec::new(),
            human: human.into(),
        }
    }

    pub fn with_claim(mut self, v: Value) -> Self {
        self.claim = v;
        self
    }
    pub fn with_verification(mut self, v: Value) -> Self {
        self.verification = Some(v);
        self
    }
    pub fn with_evidence(mut self, v: Value) -> Self {
        self.evidence = v;
        self
    }
    pub fn with_remediation(mut self, r: impl Into<String>) -> Self {
        self.remediation = Some(r.into());
        self
    }
    pub fn with_action(mut self, a: RemediationAction) -> Self {
        self.actions.push(a);
        self
    }
    pub fn with_actions(mut self, mut a: Vec<RemediationAction>) -> Self {
        self.actions.append(&mut a);
        self
    }
}

impl RemediationAction {
    /// Shorthand: a safe, idempotent root command that doesn't require reboot.
    pub fn safe_root_cmd(summary: impl Into<String>, argv: Vec<String>) -> Self {
        Self::RunCommand {
            summary: summary.into(),
            argv,
            requires_root: true,
            idempotent: true,
            risk: Risk::Safe,
            distro_id: Vec::new(),
            reboot_required: false,
        }
    }

    /// Shorthand: package install via apt/dnf — Risk::Moderate by default.
    pub fn pkg_install(
        summary: impl Into<String>,
        argv: Vec<String>,
        distro_id: Vec<String>,
        reboot_required: bool,
    ) -> Self {
        Self::RunCommand {
            summary: summary.into(),
            argv,
            requires_root: true,
            idempotent: true,
            risk: Risk::Moderate,
            distro_id,
            reboot_required,
        }
    }

    pub fn open_url(summary: impl Into<String>, url: impl Into<String>) -> Self {
        Self::OpenUrl {
            summary: summary.into(),
            url: url.into(),
        }
    }

    pub fn firmware_setup(summary: impl Into<String>, menu_path: impl Into<String>) -> Self {
        Self::FirmwareSetup {
            summary: summary.into(),
            menu_path: menu_path.into(),
        }
    }

    /// Extract a flat string command line for consumers (lamboot-doctor)
    /// that don't natively understand structured actions yet.
    pub fn flat_command(&self) -> Option<String> {
        match self {
            Self::RunCommand { argv, .. } => Some(
                argv.iter()
                    .map(|s| shell_quote(s))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            _ => None,
        }
    }
}

fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-=:+".contains(c))
    {
        return s.to_string();
    }
    let escaped = s.replace('\'', "'\\''");
    format!("'{}'", escaped)
}

/// Per-check status. The single most important field.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Both discovery and verification succeeded and agree.
    Pass,
    /// Result is acceptable but concerning (e.g. microcode old).
    Warn,
    /// Discovery claimed X, verification proved NOT-X. The key value-add.
    Fail,
    /// Pure information; no judgment.
    Info,
    /// Domain or check not applicable on this system.
    Skip,
    /// Probe couldn't run (permissions, missing tool); not a verdict.
    Error,
}

impl Status {
    /// Aggregate child statuses into a parent (domain or summary) status,
    /// using the priority: Error > Fail > Warn > Pass > Info > Skip.
    pub fn worst_of(items: impl IntoIterator<Item = Status>) -> Status {
        let mut acc = Status::Skip;
        for s in items {
            acc = match (acc, s) {
                (Status::Error, _) | (_, Status::Error) => Status::Error,
                (Status::Fail, _) | (_, Status::Fail) => Status::Fail,
                (Status::Warn, _) | (_, Status::Warn) => Status::Warn,
                (Status::Pass, _) | (_, Status::Pass) => Status::Pass,
                (Status::Info, _) | (_, Status::Info) => Status::Info,
                _ => Status::Skip,
            };
        }
        acc
    }
}

/// Severity for human-rendering. Distinct from Status because we may have an
/// Info-status check with Warning severity (e.g. an SB-enabled state warning
/// that you have only one MOK enrolled).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
    Critical,
}

/// One matched quirk per SDS-8 §8.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuirkMatchRecord {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub one_line: String,
    pub remediation_short: String,
    pub doc_url: String,
    pub matched_on: Vec<String>,
}

/// Aggregate counts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReportSummary {
    pub domains_total: u32,
    pub domains_pass: u32,
    pub domains_warn: u32,
    pub domains_fail: u32,
    pub checks_total: u32,
    pub checks_pass: u32,
    pub checks_warn: u32,
    pub checks_fail: u32,
    pub checks_info: u32,
    pub checks_skip: u32,
    pub checks_error: u32,
    pub verification_probes_run: u32,
    pub quirks_matched: u32,
    /// Suggested process exit code per SDS-8 §4.6 based on the aggregate.
    pub exit_code: i32,
}

impl ReportSummary {
    pub fn from_results(domains: &[DomainResult], quirks: &[QuirkMatchRecord]) -> Self {
        let mut s = Self::default();
        s.domains_total = u32::try_from(domains.len()).unwrap_or(u32::MAX);
        s.quirks_matched = u32::try_from(quirks.len()).unwrap_or(u32::MAX);
        let mut overall = Status::Skip;
        for d in domains {
            overall = Status::worst_of([overall, d.status]);
            match d.status {
                Status::Pass => s.domains_pass += 1,
                Status::Warn => s.domains_warn += 1,
                Status::Fail | Status::Error => s.domains_fail += 1,
                _ => {}
            }
            for c in &d.checks {
                s.checks_total += 1;
                match c.status {
                    Status::Pass => s.checks_pass += 1,
                    Status::Warn => s.checks_warn += 1,
                    Status::Fail => s.checks_fail += 1,
                    Status::Info => s.checks_info += 1,
                    Status::Skip => s.checks_skip += 1,
                    Status::Error => s.checks_error += 1,
                }
                if c.verification.is_some() {
                    s.verification_probes_run += 1;
                }
            }
        }
        // Has any quirk_match with critical severity?
        let has_critical_quirk = quirks.iter().any(|q| q.severity == "critical");
        s.exit_code = if has_critical_quirk {
            4 // EXIT_UNSAFE
        } else {
            match overall {
                Status::Pass | Status::Info | Status::Skip => 0,
                Status::Warn => 2,
                Status::Fail => 8, // EXIT_VERIFICATION_FAIL
                Status::Error => 1,
            }
        };
        let _ = BTreeMap::<u8, u8>::new(); // suppress unused-import lint placeholder
        s
    }
}
