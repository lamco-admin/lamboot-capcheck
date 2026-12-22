//! Domain 9: CPU / platform - full identity + microcode age + security features.
//!
//! Microcode age check is data-driven: a compiled-in table maps
//! (vendor, family, model) → minimum-known-current revision + reference date,
//! sourced from public Intel + AMD microcode releases. Operators with hardware
//! ahead of the table get a "table is older than your CPU" note rather than
//! a false WARN.

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, RemediationAction, Severity, Status};

pub struct CpuPlatformDomain;

impl CapabilityDomain for CpuPlatformDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();
        let cpuinfo = ctx.read_to_string("/proc/cpuinfo").unwrap_or_default();
        let cpus = parse_cpuinfo(&cpuinfo);
        if cpus.is_empty() {
            checks.push(CheckResult::skip(
                "cpu-platform.identity",
                "Could not read /proc/cpuinfo",
            ));
            return DomainResult {
                name: DomainName::CpuPlatform,
                status: Status::Skip,
                checks,
            };
        }

        let cpu0 = &cpus[0];
        checks.push(
            CheckResult::pass(
                "cpu-platform.identity",
                format!(
                    "CPU: {} family={} model={} stepping={} - {} - microcode {}",
                    cpu0.vendor,
                    cpu0.family,
                    cpu0.model,
                    cpu0.stepping,
                    cpu0.model_name,
                    cpu0.microcode
                ),
            )
            .with_claim(json!({
                "vendor": cpu0.vendor,
                "family": cpu0.family,
                "model": cpu0.model,
                "stepping": cpu0.stepping,
                "model_name": cpu0.model_name,
                "microcode_rev": cpu0.microcode,
                "logical_cpu_count": cpus.len(),
            })),
        );

        // Full security feature inventory
        let mut features = serde_json::Map::new();
        for f in [
            "smep",
            "smap",
            "umip",
            "ibrs",
            "stibp",
            "ssbd",
            "ibpb",
            "ssb_no",
            "cet_ss",
            "cet_ibt",
            "shstk",
            "pku",
            "ospke",
            "ept",
            "vmx",
            "svm",
            "tsx",
            "tsx_ctrl",
            "rdrand",
            "rdseed",
            "tdx",
            "sgx",
            "vt-d",
            "amd-vi",
            "nx",
            "mds_clear",
            "md_clear",
            "tme",
            "mktme",
        ] {
            features.insert(
                f.to_string(),
                serde_json::Value::Bool(cpu0.flags.iter().any(|w| w == f)),
            );
        }
        checks.push(
            CheckResult::pass("cpu-platform.security-features", "see claim")
                .with_claim(serde_json::Value::Object(features)),
        );

        // Microcode age - data-table lookup
        if let Some((status, narrative, ver_json)) =
            microcode_age_check(&cpu0.vendor, cpu0.family, cpu0.model, &cpu0.microcode)
        {
            let actions = microcode_actions(ctx, &cpu0.vendor, status);
            checks.push(
                CheckResult {
                    name: "cpu-platform.microcode-age".to_string(),
                    status,
                    severity: match status {
                        Status::Warn => Severity::Warning,
                        Status::Fail => Severity::Error,
                        _ => Severity::Info,
                    },
                    claim: ver_json,
                    verification: None,
                    evidence: serde_json::Value::Null,
                    remediation: match status {
                        Status::Warn | Status::Fail => Some(
                            "Update microcode via your distro's intel-microcode / amd64-microcode package, or by rebuilding the kernel's initramfs with the latest /lib/firmware/intel-ucode (or amd-ucode).".to_string(),
                        ),
                        _ => None,
                    },
                    quirk_refs: Vec::new(),
                    actions,
                    human: narrative,
                },
            );
        }

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::CpuPlatform,
            status,
            checks,
        }
    }

    fn verify(&self, _ctx: &Context, _result: &mut DomainResult) {
        // Discovery already covers verification for this domain.
    }
}

#[derive(Debug)]
struct CpuRecord {
    vendor: String,
    family: u32,
    model: u32,
    stepping: u32,
    model_name: String,
    microcode: String,
    flags: Vec<String>,
}

fn parse_cpuinfo(text: &str) -> Vec<CpuRecord> {
    let mut out = Vec::new();
    let mut cur: Option<CpuRecord> = None;
    for line in text.lines() {
        if line.is_empty() {
            if let Some(r) = cur.take() {
                out.push(r);
            }
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        let rec = cur.get_or_insert(CpuRecord {
            vendor: String::new(),
            family: 0,
            model: 0,
            stepping: 0,
            model_name: String::new(),
            microcode: String::new(),
            flags: Vec::new(),
        });
        match k {
            "vendor_id" => rec.vendor = v.to_string(),
            "cpu family" => rec.family = v.parse().unwrap_or(0),
            "model" => rec.model = v.parse().unwrap_or(0),
            "stepping" => rec.stepping = v.parse().unwrap_or(0),
            "model name" => rec.model_name = v.to_string(),
            "microcode" => rec.microcode = v.to_string(),
            "flags" => rec.flags = v.split_whitespace().map(String::from).collect(),
            _ => {}
        }
    }
    if let Some(r) = cur.take() {
        out.push(r);
    }
    out
}

/// Compiled-in microcode age reference data. Each row: (vendor, family,
/// model, minimum-revision-considered-current, reference-date). Operators
/// with hardware not in the table get an "out-of-table" Info result.
const MICROCODE_REFERENCE: &[(&str, u32, u32, u32, &str)] = &[
    // Intel: vendor=GenuineIntel, family=6, model varies
    ("GenuineIntel", 6, 0x9E, 0x00F4, "2024-04"), // Coffee Lake (8th/9th gen)
    ("GenuineIntel", 6, 0xA5, 0x00F8, "2024-04"), // Coffee Lake Refresh
    ("GenuineIntel", 6, 0x6A, 0xD0003E7, "2024-10"), // Ice Lake-SP
    ("GenuineIntel", 6, 0x8F, 0x2B000620, "2024-10"), // Sapphire Rapids
    ("GenuineIntel", 6, 0xCF, 0x21000291, "2024-10"), // Emerald Rapids
    ("GenuineIntel", 6, 0xAD, 0x21000291, "2024-10"), // Granite Rapids
    // AMD: vendor=AuthenticAMD, family/model is family-of-family+ext
    // The microcode revision format differs (e.g. 0x0a60120c for Zen 4).
    // We compare hex strings (loose match), reporting if substantially older.
    ("AuthenticAMD", 25, 0x60, 0x0a601209, "2024-10"), // Zen 4 (Genoa / 7000-series)
    ("AuthenticAMD", 25, 0x61, 0x0a601209, "2024-10"), // Zen 4
    ("AuthenticAMD", 25, 0x70, 0x0a705103, "2024-10"), // Zen 4 (Phoenix)
    ("AuthenticAMD", 26, 0x44, 0x0a601209, "2025-06"), // Zen 5 (Granite Ridge)
];

fn microcode_age_check(
    vendor: &str,
    family: u32,
    model: u32,
    current_str: &str,
) -> Option<(Status, String, serde_json::Value)> {
    let current = parse_microcode(current_str)?;
    for &(v, f, m, min_rev, date) in MICROCODE_REFERENCE {
        if v == vendor && f == family && m == model {
            let status = if current >= u64::from(min_rev) {
                Status::Pass
            } else {
                Status::Warn
            };
            let narrative = if current >= u64::from(min_rev) {
                format!(
                    "Microcode revision {:#x} ≥ reference {:#x} (vendor table {}). Current.",
                    current, min_rev, date
                )
            } else {
                format!(
                    "Microcode revision {:#x} < reference {:#x} (vendor table {}). Update recommended.",
                    current, min_rev, date
                )
            };
            return Some((
                status,
                narrative,
                json!({
                    "current_rev_hex": current_str,
                    "current_rev_int": current,
                    "reference_rev": format!("{:#x}", min_rev),
                    "reference_date": date,
                }),
            ));
        }
    }
    // CPU not in reference table - report as info
    Some((
        Status::Info,
        format!(
            "CPU {}/{}/{} not in microcode reference table; microcode rev {} reported as-is. (Vendor table v0.1; update via `lamboot-capcheck plugins` for newer revs.)",
            vendor, family, model, current_str
        ),
        json!({
            "current_rev_hex": current_str,
            "reference_table_version": "0.1 (compiled in 2026-05)",
        }),
    ))
}

fn parse_microcode(s: &str) -> Option<u64> {
    if let Some(rest) = s.strip_prefix("0x") {
        u64::from_str_radix(rest, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn microcode_actions(ctx: &Context, vendor: &str, status: Status) -> Vec<RemediationAction> {
    if status != Status::Warn && status != Status::Fail {
        return Vec::new();
    }
    let is_amd = vendor == "AuthenticAMD";
    let pkg_deb = if is_amd {
        "amd64-microcode"
    } else {
        "intel-microcode"
    };
    let pkg_rpm = if is_amd {
        "amd-ucode-firmware"
    } else {
        "microcode_ctl"
    };
    let pkg_arch = if is_amd { "amd-ucode" } else { "intel-ucode" };

    let mut actions = Vec::new();
    if ctx.is_distro_family(&["debian", "ubuntu"]) {
        actions.push(RemediationAction::pkg_install(
            format!(
                "Install {} via apt (microcode applies at next reboot)",
                pkg_deb
            ),
            vec![
                "apt-get".into(),
                "install".into(),
                "-y".into(),
                pkg_deb.into(),
            ],
            vec!["debian".into(), "ubuntu".into()],
            true,
        ));
    } else if ctx.is_distro_family(&["fedora", "rhel"]) {
        actions.push(RemediationAction::pkg_install(
            format!(
                "Install {} via dnf (microcode applies at next reboot)",
                pkg_rpm
            ),
            vec!["dnf".into(), "install".into(), "-y".into(), pkg_rpm.into()],
            vec!["fedora".into(), "rhel".into()],
            true,
        ));
    } else if ctx.is_distro_family(&["arch"]) {
        actions.push(RemediationAction::pkg_install(
            format!("Install {} via pacman (then add to initramfs)", pkg_arch),
            vec![
                "pacman".into(),
                "-S".into(),
                "--noconfirm".into(),
                pkg_arch.into(),
            ],
            vec!["arch".into()],
            true,
        ));
    } else if ctx.is_distro_family(&[
        "opensuse",
        "suse",
        "opensuse-tumbleweed",
        "opensuse-leap",
        "sles",
    ]) {
        let pkg_suse = if is_amd { "ucode-amd" } else { "ucode-intel" };
        actions.push(RemediationAction::pkg_install(
            format!(
                "Install {} via zypper (microcode applies at next reboot)",
                pkg_suse
            ),
            vec![
                "zypper".into(),
                "install".into(),
                "-y".into(),
                pkg_suse.into(),
            ],
            vec!["opensuse".into(), "suse".into()],
            true,
        ));
    } else {
        actions.push(RemediationAction::open_url(
            "Update CPU microcode via your distro's package manager",
            "https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/remediation.md#microcode-age",
        ));
    }
    actions
}
