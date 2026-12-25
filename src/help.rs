//! Static help registry - the rdpdo dual-inline-help architectural pattern,
//! translated to lamboot-capcheck.
//!
//! Single source of truth for every subcommand / domain / check's
//! documentation. Three rendering surfaces:
//!
//! 1. `clap`'s `--help` via `after_help = crate::help::after_help_text()`
//! 2. Runtime `help` subcommand via `full_help()`
//! 3. Runtime `help <NAME>` deep-dive via `detail_help(name)`
//!
//! Adding a check: add a `CheckDoc` literal to `ALL_CHECKS` below. No code
//! gen, no macros. The static array IS the doc surface.

use std::fmt::Write;

// ── Data model ─────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Audit,
    Discovery,
    Verification,
    Baseline,
    Snapshot,
    Reporting,
    Plugins,
    Help,
    Firmware,
    SecureBootStack,
    TpmStack,
    BootStack,
    StorageStack,
    AcpiStack,
    Cpu,
    Network,
    Hypervisor,
    Quirks,
    LamBootIntegration,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Self::Audit => "Audit",
            Self::Discovery => "Discovery",
            Self::Verification => "Verification",
            Self::Baseline => "Baseline",
            Self::Snapshot => "Snapshot",
            Self::Reporting => "Reporting",
            Self::Plugins => "Plugins",
            Self::Help => "Help",
            Self::Firmware => "Firmware identity",
            Self::SecureBootStack => "Secure Boot stack",
            Self::TpmStack => "TPM",
            Self::BootStack => "Boot mode + entries",
            Self::StorageStack => "Storage + ESP + BLS",
            Self::AcpiStack => "ACPI",
            Self::Cpu => "CPU + platform",
            Self::Network => "Network boot",
            Self::Hypervisor => "Hypervisor identity",
            Self::Quirks => "DMI quirks",
            Self::LamBootIntegration => "LamBoot integration (Layer 2)",
        }
    }
}

const CATEGORY_ORDER: &[Category] = &[
    // Subcommands first
    Category::Audit,
    Category::Discovery,
    Category::Verification,
    Category::Baseline,
    Category::Snapshot,
    Category::Reporting,
    Category::Plugins,
    Category::Help,
    // Then domains
    Category::Firmware,
    Category::SecureBootStack,
    Category::TpmStack,
    Category::BootStack,
    Category::StorageStack,
    Category::AcpiStack,
    Category::Cpu,
    Category::Network,
    Category::Hypervisor,
    Category::Quirks,
    // Layer 2 last
    Category::LamBootIntegration,
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Maturity {
    Experimental,
    Stable,
    Deprecated,
}

pub struct CheckDoc {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub category: Category,
    pub summary: &'static str,
    pub syntax: &'static str,
    pub args: &'static [(&'static str, &'static str)],
    pub examples: &'static [&'static str],
    pub root_required: bool,
    pub network_required: bool,
    pub offline_capable: bool,
    pub lamboot_only: bool,
    pub maturity: Maturity,
    pub notes: &'static str,
    pub see_also: &'static [&'static str],
    pub doc_url: &'static str,
}

// ── Accessors ──────────────────────────────────────────────────────────

pub fn all_checks() -> &'static [CheckDoc] {
    ALL_CHECKS
}

pub fn check_by_name(name: &str) -> Option<&'static CheckDoc> {
    ALL_CHECKS
        .iter()
        .find(|c| c.name == name || c.aliases.contains(&name))
}

pub fn all_check_names() -> Vec<&'static str> {
    let mut names: Vec<&'static str> = ALL_CHECKS.iter().map(|c| c.name).collect();
    names.sort_unstable();
    names
}

pub fn all_domain_names() -> Vec<&'static str> {
    use crate::report::DomainName as D;
    vec![
        D::FirmwareId,
        D::UefiRuntime,
        D::SecureBoot,
        D::ShimMok,
        D::Tpm,
        D::BootMode,
        D::StorageBoot,
        D::Acpi,
        D::CpuPlatform,
        D::NetworkBoot,
        D::Hypervisor,
        D::DmiQuirks,
    ]
    .into_iter()
    .map(super::report::DomainName::as_cli_name)
    .collect()
}

pub fn checks_in_category(cat: Category) -> Vec<&'static CheckDoc> {
    ALL_CHECKS.iter().filter(|c| c.category == cat).collect()
}

// ── Renderers ──────────────────────────────────────────────────────────

/// Brief listing for `--help` after_help. Categories with subcommand/domain
/// summary lines, no examples.
pub fn after_help_text() -> String {
    let mut out = String::new();
    out.push_str("\nSubcommands and domains by category:\n");
    for &cat in CATEGORY_ORDER {
        let items = checks_in_category(cat);
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n  {}", cat.label());
        for it in items {
            let _ = writeln!(out, "    {:<28}  {}", it.name, it.summary);
        }
    }
    out.push_str("\nRun `lamboot-capcheck help <name>` for arguments, examples, and notes.\n");
    out
}

/// Full registry - every entry with summary + syntax + first example.
/// What `lamboot-capcheck help` prints.
pub fn full_help() -> String {
    let mut out = String::new();
    out.push_str("lamboot-capcheck - firmware/BIOS capability detection + verification\n\n");
    out.push_str(
        "Inline help registry. Every subcommand and domain is listed.\n\
         Use `lamboot-capcheck help <name>` for a deep-dive on any entry.\n",
    );
    for &cat in CATEGORY_ORDER {
        let items = checks_in_category(cat);
        if items.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n── {} ──", cat.label());
        for it in items {
            let _ = writeln!(out, "\n  {}", it.name);
            if !it.aliases.is_empty() {
                let _ = writeln!(out, "    aliases:  {}", it.aliases.join(", "));
            }
            let _ = writeln!(out, "    summary:  {}", it.summary);
            let _ = writeln!(out, "    syntax:   {}", it.syntax);
            if let Some(first) = it.examples.first() {
                let _ = writeln!(out, "    example:  {}", first);
            }
        }
    }
    out
}

/// Deep-dive on one entry. None if no entry matches.
pub fn detail_help(name: &str) -> Option<String> {
    let it = check_by_name(name)?;
    let mut out = String::new();
    let _ = writeln!(out, "{}", it.name);
    if !it.aliases.is_empty() {
        let _ = writeln!(out, "  aliases:  {}", it.aliases.join(", "));
    }
    let _ = writeln!(out, "  category: {}", it.category.label());
    let _ = writeln!(out, "  summary:  {}", it.summary);
    let _ = writeln!(out, "  syntax:   {}", it.syntax);
    if !it.args.is_empty() {
        out.push_str("\n  arguments:\n");
        for (a, d) in it.args {
            let _ = writeln!(out, "    {:<28} {}", a, d);
        }
    }
    if !it.examples.is_empty() {
        out.push_str("\n  examples:\n");
        for e in it.examples {
            let _ = writeln!(out, "    {}", e);
        }
    }
    out.push_str("\n  capability:\n");
    let _ = writeln!(out, "    root required:    {}", it.root_required);
    let _ = writeln!(out, "    network required: {}", it.network_required);
    let _ = writeln!(out, "    offline capable:  {}", it.offline_capable);
    if it.lamboot_only {
        out.push_str("    lamboot-only:     true\n");
    }
    let _ = writeln!(
        out,
        "    maturity:         {}",
        match it.maturity {
            Maturity::Experimental => "experimental",
            Maturity::Stable => "stable",
            Maturity::Deprecated => "deprecated",
        }
    );
    if !it.notes.is_empty() {
        out.push_str("\n  notes:\n    ");
        out.push_str(&it.notes.replace('\n', "\n    "));
        out.push('\n');
    }
    if !it.see_also.is_empty() {
        let _ = writeln!(out, "\n  see also: {}", it.see_also.join(", "));
    }
    if !it.doc_url.is_empty() {
        let _ = writeln!(out, "  docs:     {}", it.doc_url);
    }
    Some(out)
}

// ── Registry ───────────────────────────────────────────────────────────
//
// Adding a new check is just a matter of pushing a CheckDoc onto this array.
// Order within a category is preserved for human listings; alphabetical
// by check name is fine but not required.

const ALL_CHECKS: &[CheckDoc] = &[
    // ── Audit ─────────────────────────────────────────────────────────
    CheckDoc {
        name: "audit",
        aliases: &["a", "all"],
        category: Category::Audit,
        summary: "Run all 12 domains in discover + verify mode",
        syntax: "audit [--strict] [--exit-on-fail]",
        args: &[
            (
                "--strict",
                "Treat WARN as FAIL, so a warning exits 8 instead of 2 (only audit applies it)",
            ),
            (
                "--exit-on-fail",
                "Exit 8 if any check reports FAIL, even with a critical quirk (4). A warning still exits 2",
            ),
        ],
        examples: &[
            "lamboot-capcheck audit",
            "lamboot-capcheck --strict --exit-on-fail audit",
            "lamboot-capcheck --json --output /var/lib/lamboot/audit.json audit",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Default if no subcommand is given. Independent domains run in parallel up to --threads.\nA warning exits 2 with or without --exit-on-fail; no option makes it exit 0. Exit status: 0 nothing to report, 1 error, 2 a check warned, 4 a critical quirk matched, 7 an input isn't available, 8 a check failed.",
        see_also: &["discover", "verify", "report"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#audit",
    },
    CheckDoc {
        name: "discover",
        aliases: &[],
        category: Category::Discovery,
        summary: "Discovery only (read what the firmware claims), no verification",
        syntax: "discover <DOMAIN>...",
        args: &[("<DOMAIN>", "One or more domain names (see 'help')")],
        examples: &[
            "lamboot-capcheck discover firmware-id",
            "lamboot-capcheck discover firmware-id boot-mode secure-boot",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Faster than `verify` and safer (no probe-time writes). Suitable for periodic fleet inventory.",
        see_also: &["verify", "audit"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#discover",
    },
    CheckDoc {
        name: "verify",
        aliases: &[],
        category: Category::Verification,
        summary: "Discovery + verification probes for the listed domains",
        syntax: "verify <DOMAIN>...",
        args: &[("<DOMAIN>", "One or more domain names")],
        examples: &[
            "lamboot-capcheck verify secure-boot",
            "lamboot-capcheck --json verify firmware-id boot-mode storage-boot",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Verification probes EXERCISE what discovery CLAIMS. The discovery-vs-reality mismatch reports as Status::Fail and exits with code 8 (EXIT_VERIFICATION_FAIL).",
        see_also: &["discover", "audit"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#verify",
    },
    // ── Help ──────────────────────────────────────────────────────────
    CheckDoc {
        name: "help",
        aliases: &["h"],
        category: Category::Help,
        summary: "Three-surface inline help: bare prints full listing; with arg, deep-dives",
        syntax: "help [SUBCOMMAND_OR_DOMAIN]",
        args: &[("[NAME]", "Subcommand or domain to deep-dive on")],
        examples: &[
            "lamboot-capcheck help",
            "lamboot-capcheck help secure-boot",
            "lamboot-capcheck help baseline",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Driven from the same static [CheckDoc] registry as clap's --help. No doc drift.",
        see_also: &[],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#help",
    },
    // ── Baseline ──────────────────────────────────────────────────────
    CheckDoc {
        name: "baseline",
        aliases: &[],
        category: Category::Baseline,
        summary: "Save / diff capability snapshots",
        syntax: "baseline save <PATH> | baseline diff <PATH> [PATH]",
        args: &[
            ("save <PATH>", "Capture current state to a JSON file"),
            ("diff <PATH>", "Compare current vs saved baseline"),
            ("diff <PATH> <PATH>", "Compare two saved baselines"),
            (
                "--include-verification",
                "Save verification results too (larger)",
            ),
            (
                "--exit-on-regression",
                "Nonzero exit only on regressions, not changes",
            ),
        ],
        examples: &[
            "lamboot-capcheck baseline save /var/lib/lamboot/baseline.json",
            "lamboot-capcheck baseline diff /var/lib/lamboot/baseline.json",
            "lamboot-capcheck baseline diff old.json new.json --exit-on-regression",
        ],
        root_required: false,
        network_required: false,
        offline_capable: false,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Baseline files are schema-versioned. Diff distinguishes 'changes' (any difference) from 'regressions' (claim was previously verified, now isn't).",
        see_also: &["audit", "snapshot"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#baseline",
    },
    // ── Snapshot ──────────────────────────────────────────────────────
    CheckDoc {
        name: "snapshot",
        aliases: &[],
        category: Category::Snapshot,
        summary: "Capture all read inputs to a bundle for offline replay / fixture creation",
        syntax: "snapshot --bundle <DIR>",
        args: &[("--bundle <DIR>", "Where to write the captured bundle tree")],
        examples: &["sudo lamboot-capcheck snapshot --bundle /tmp/host-capture/"],
        root_required: true,
        network_required: false,
        offline_capable: false,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Copies the inputs the checks read (DMI, the Secure Boot, Boot#### and shim EFI variables, the ACPI tables the checks parse, network, block and TPM entries, /proc and /etc/os-release) into a directory replayable via --offline-bundle. Nothing else is taken. The Windows product key table (MSDM) and vendor EFI variables stay out, and it does not run efibootmgr or mokutil. The bundle is mode 0700 and still holds this machine's serial number, UUID, host name, MAC addresses and kernel command line, so read it before you share it. `report` makes a redacted summary that is safe to attach.",
        see_also: &["--offline-bundle"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#snapshot",
    },
    CheckDoc {
        name: "evidence-bundle",
        aliases: &[],
        category: Category::Snapshot,
        summary: "Microsoft shim-review evidence collection",
        syntax: "evidence-bundle --output <DIR>",
        args: &[("--output <DIR>", "Where to assemble the evidence bundle")],
        examples: &["sudo lamboot-capcheck evidence-bundle --output /tmp/shim-review/"],
        root_required: true,
        network_required: false,
        offline_capable: false,
        lamboot_only: false,
        maturity: Maturity::Experimental,
        notes: "Produces a curated bundle aligned with the rhboot/shim-review documented input requirements: SB cert chain, db/dbx contents, SBAT entries and MOK list state, plus the TPM PCR values and the ACPI tables the checks read. It does not collect the kernel signing chain. The bundle isn't redacted and --redact has no effect on it, because the evidence is meant to be sent to the reviewer as it is; report.json inside holds the host name, so read the bundle before sending it.",
        see_also: &["secure-boot", "shim-mok"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#evidence-bundle",
    },
    // ── Reporting ─────────────────────────────────────────────────────
    CheckDoc {
        name: "report",
        aliases: &[],
        category: Category::Reporting,
        summary: "Convenience: equivalent to `audit --format markdown --redact`",
        syntax: "report [--no-redact]",
        args: &[("--no-redact", "Include PII (serials, MACs, UUIDs)")],
        examples: &["lamboot-capcheck report > firmware-report.md"],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Output is paste-able Markdown by default with PII redacted. Use for bug-report attachments and support tickets.",
        see_also: &["audit"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#report",
    },
    // ── Firmware identity ─────────────────────────────────────────────
    CheckDoc {
        name: "firmware-id",
        aliases: &["fwid", "system-id"],
        category: Category::Firmware,
        summary: "SMBIOS Type 0/1 identity + cross-source consistency",
        syntax: "discover|verify firmware-id",
        args: &[],
        examples: &[
            "lamboot-capcheck discover firmware-id",
            "lamboot-capcheck check firmware-id.smbios-consistency",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Reads /sys/firmware/dmi/tables/DMI directly + /sys/class/dmi/id/* text mirrors. Cross-source consistency probe catches kernel-vs-firmware drift.",
        see_also: &["dmi-quirks", "hypervisor"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#firmware-id",
    },
    // ── Boot mode ─────────────────────────────────────────────────────
    CheckDoc {
        name: "boot-mode",
        aliases: &["boot"],
        category: Category::BootStack,
        summary: "UEFI vs BIOS + UEFI Boot#### entries + BootCurrent / BootOrder",
        syntax: "discover|verify boot-mode",
        args: &[],
        examples: &[
            "lamboot-capcheck discover boot-mode",
            "lamboot-capcheck check boot-mode.boot-entries",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Detects firmware mode via /sys/firmware/efi presence. Reads efivars to enumerate Boot#### entries; does NOT shell out to efibootmgr.",
        see_also: &["storage-boot"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#boot-mode",
    },
    // ── Secure Boot ───────────────────────────────────────────────────
    CheckDoc {
        name: "secure-boot",
        aliases: &["sb"],
        category: Category::SecureBootStack,
        summary: "Secure Boot state + key hierarchy + dbx presence + cert-chain verification",
        syntax: "discover|verify secure-boot",
        args: &[],
        examples: &[
            "lamboot-capcheck verify secure-boot",
            "lamboot-capcheck check secure-boot.state",
            "lamboot-capcheck check secure-boot.cert-chain",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Reads efivars directly (SecureBoot, SetupMode, PK, KEK, db, dbx). Cert chain verification uses x509-parser to walk a sampled db cert to a known root.",
        see_also: &["shim-mok", "secure-boot.cert-chain"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#secure-boot",
    },
    // ── shim-mok ──────────────────────────────────────────────────────
    CheckDoc {
        name: "shim-mok",
        aliases: &["mok", "sbat"],
        category: Category::SecureBootStack,
        summary: "shim presence + version + SBAT entries + MOK list state",
        syntax: "discover|verify shim-mok",
        args: &[],
        examples: &[
            "lamboot-capcheck verify shim-mok",
            "lamboot-capcheck check shim-mok.mok-list",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Reads MokListRT/MokListX/MokListTrustedRT from efivars. Cross-checks shim version against known-bug DB (e.g. Debian #1013320 RSA-4096 freeze).",
        see_also: &["secure-boot"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#shim-mok",
    },
    // ── TPM ───────────────────────────────────────────────────────────
    CheckDoc {
        name: "tpm",
        aliases: &["tpm2"],
        category: Category::TpmStack,
        summary: "TPM 2.0 presence + GetCapability + PCR 0-7 read (skips on systems without TPM)",
        syntax: "discover|verify tpm",
        args: &[],
        examples: &["sudo lamboot-capcheck verify tpm"],
        root_required: true,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Experimental,
        notes: "v1.0 uses a narrow in-house TPM2 client over /dev/tpmrm0. Full ESAPI coverage (sessions, policy, NV index, TPM2_Quote) deferred to v1.1 behind the `tpm` feature flag (tss-esapi C dep).",
        see_also: &[],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#tpm",
    },
    // ── Storage / boot ────────────────────────────────────────────────
    CheckDoc {
        name: "storage-boot",
        aliases: &["esp"],
        category: Category::StorageStack,
        summary: "Partition table type + ESP location + utilization + BLS entries + PE32+ loaders",
        syntax: "discover|verify storage-boot",
        args: &[],
        examples: &[
            "lamboot-capcheck verify storage-boot",
            "lamboot-capcheck check storage-boot.esp-free-space",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Verification: every *.efi on ESP is parsed as PE32+ and validated against the running CPU architecture. BLS entries parsed per BLS Type 1 spec.",
        see_also: &["boot-mode"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#storage-boot",
    },
    // ── ACPI ──────────────────────────────────────────────────────────
    CheckDoc {
        name: "acpi",
        aliases: &[],
        category: Category::AcpiStack,
        summary: "ACPI revision + table list + checksum verification + key tables parsed",
        syntax: "discover|verify acpi",
        args: &[],
        examples: &["lamboot-capcheck verify acpi"],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Experimental,
        notes: "Verifies the 8-bit sum-to-zero checksum on every ACPI table. Reports unsigned tables. Parses FADT, MADT, MCFG, DMAR, IVRS where present.",
        see_also: &["cpu-platform"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#acpi",
    },
    // ── CPU / platform ────────────────────────────────────────────────
    CheckDoc {
        name: "cpu-platform",
        aliases: &["cpu"],
        category: Category::Cpu,
        summary: "CPUID vendor/family/model + microcode revision + security features",
        syntax: "discover|verify cpu-platform",
        args: &[],
        examples: &["lamboot-capcheck discover cpu-platform"],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Reads /proc/cpuinfo, /sys/devices/system/cpu/. Microcode age check is data-table driven (offline; no network).",
        see_also: &["hypervisor"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#cpu-platform",
    },
    // ── Network boot ──────────────────────────────────────────────────
    CheckDoc {
        name: "network-boot",
        aliases: &["netboot", "pxe"],
        category: Category::Network,
        summary: "PXE/HTTP boot capability + network device list",
        syntax: "discover|verify network-boot",
        args: &[],
        examples: &["lamboot-capcheck discover network-boot"],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Experimental,
        notes: "Detects PXEv4/PXEv6/HTTPv4/HTTPv6 boot capability from Boot#### entries (no actual network probe).",
        see_also: &["boot-mode"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#network-boot",
    },
    // ── Hypervisor ────────────────────────────────────────────────────
    CheckDoc {
        name: "hypervisor",
        aliases: &["hv"],
        category: Category::Hypervisor,
        summary: "Hypervisor identity: SMBIOS vs CPUID vs DMI three-way cross-check",
        syntax: "discover|verify hypervisor",
        args: &[],
        examples: &["lamboot-capcheck verify hypervisor"],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Reports inconsistencies (SMBIOS says QEMU but CPUID says VMware → suspicious).",
        see_also: &["firmware-id", "cpu-platform"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#hypervisor",
    },
    // ── UEFI runtime ──────────────────────────────────────────────────
    CheckDoc {
        name: "uefi-runtime",
        aliases: &["runtime"],
        category: Category::BootStack,
        summary: "EFI System Table revision + Runtime Services revision + variable round-trip (opt-in)",
        syntax: "discover|verify uefi-runtime [--invasive]",
        args: &[(
            "--invasive",
            "Allow nvram-round-trip probe (creates + deletes a test UEFI variable; requires root)",
        )],
        examples: &[
            "lamboot-capcheck discover uefi-runtime",
            "sudo lamboot-capcheck verify uefi-runtime --invasive",
        ],
        root_required: true,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Experimental,
        notes: "NVRAM round-trip probe creates a variable in a Lamco-reserved GUID namespace, reads it back, and deletes it. Opt-in via --invasive due to writes.",
        see_also: &["secure-boot"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#uefi-runtime",
    },
    // ── DMI quirks ────────────────────────────────────────────────────
    CheckDoc {
        name: "dmi-quirks",
        aliases: &["quirks"],
        category: Category::Quirks,
        summary: "Match the system's DMI fingerprint against the compiled-in quirks DB",
        syntax: "quirks [--list | --match | --validate | --diff-runtime]",
        args: &[
            ("--list", "Print all known quirks in the database"),
            (
                "--match",
                "Match against the running system (default if no flag)",
            ),
            ("--validate", "Validate the quirks DB schema (CI use)"),
            (
                "--diff-runtime",
                "Diff against lamboot-core firmware_quirks (needs a build with the lamboot-integration feature and --lamboot)",
            ),
        ],
        examples: &[
            "lamboot-capcheck quirks",
            "lamboot-capcheck quirks --list",
            "lamboot-capcheck quirks --validate",
            "lamboot-capcheck --lamboot quirks --diff-runtime",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: false,
        maturity: Maturity::Stable,
        notes: "Quirks DB is compiled into the binary at build time from quirks.d/*.toml. Plugin-supplied quirks merge into the in-binary list.",
        see_also: &["firmware-id"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#dmi-quirks",
    },
    // ── Plugins ───────────────────────────────────────────────────────
    CheckDoc {
        name: "plugins",
        aliases: &[],
        category: Category::Plugins,
        summary: "Discover, describe, and execute plugin binaries",
        syntax: "plugins [--list | --describe <NAME> | --exec <NAME>]",
        args: &[
            ("--list", "List all discovered plugins"),
            (
                "--describe <NAME>",
                "Print the plugin's capability manifest",
            ),
            ("--exec <NAME>", "Execute the plugin's run action directly"),
        ],
        examples: &["lamboot-capcheck plugins --list"],
        root_required: false,
        network_required: false,
        offline_capable: false,
        lamboot_only: false,
        maturity: Maturity::Experimental,
        notes: "Subprocess plugin protocol: any binary on $PATH or in --plugin-dir named `lamboot-capcheck-plugin-*` is discovered + invoked via JSON in/out.",
        see_also: &[],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#plugins",
    },
    // ── LamBoot Layer 2 ───────────────────────────────────────────────
    CheckDoc {
        name: "--lamboot",
        aliases: &[],
        category: Category::LamBootIntegration,
        summary: "Accepted for compatibility; no effect on the output yet",
        syntax: "(global flag) --lamboot [subcommand...]",
        args: &[],
        examples: &[
            "lamboot-capcheck --lamboot",
            "lamboot-capcheck --lamboot quirks --diff-runtime",
        ],
        root_required: false,
        network_required: false,
        offline_capable: true,
        lamboot_only: true,
        maturity: Maturity::Stable,
        notes: "Accepted for compatibility. It has no effect on the output in this version: the LamBoot add-ons exist only in builds with the opt-in `lamboot-integration` feature, and even there --lamboot only prints a notice.",
        see_also: &["dmi-quirks"],
        doc_url: "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/commands.md#--lamboot",
    },
];
