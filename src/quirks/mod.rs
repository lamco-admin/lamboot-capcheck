//! Quirks knowledge base.
//!
//! Per SDS-8 §8: curated TOML files in `quirks.d/` compiled into the binary
//! at build time via `build.rs` + `include_str!`. Plugin-supplied quirks
//! merge into the in-binary list at runtime (v0.3+).

pub mod schema;

use std::sync::OnceLock;

use regex::Regex;
use schema::Quirk;

use crate::ctx::Context;
use crate::report::{DomainResult, QuirkMatchRecord};

/// Source files compiled in via include_str!. Adding a new quirk = add a
/// new file under quirks.d/ + add a line here.
const COMPILED_QUIRKS: &[(&str, &str)] = &[
    (
        "asus-g10aj-conout-fat-coupling",
        include_str!("../../quirks.d/asus-g10aj-conout-fat-coupling.toml"),
    ),
    (
        "debian-bug-1013320-thinkpad-x280-rsa4096-mok-freeze",
        include_str!("../../quirks.d/debian-bug-1013320-thinkpad-x280.toml"),
    ),
    (
        "qemu-q35-shpchp-error-16-benign",
        include_str!("../../quirks.d/qemu-q35-shpchp-error-16.toml"),
    ),
    (
        "qemu-i440fx-pcie-incompatible",
        include_str!("../../quirks.d/qemu-i440fx-pcie-incompatible.toml"),
    ),
    (
        "ami-2024-secure-boot-cleared",
        include_str!("../../quirks.d/ami-2024-secure-boot-cleared.toml"),
    ),
    (
        "lenovo-ideapad-300-emergency-shutdown",
        include_str!("../../quirks.d/lenovo-ideapad-300-emergency-shutdown.toml"),
    ),
    (
        "shim-15-4-7-rsa4096-known-issue",
        include_str!("../../quirks.d/shim-15-4-7-rsa4096-known-issue.toml"),
    ),
    (
        "proxmox-pve-zfs-on-root-pbt",
        include_str!("../../quirks.d/proxmox-pve-zfs-on-root-pbt.toml"),
    ),
    (
        "lvm-thin-pool-not-supported-v1",
        include_str!("../../quirks.d/lvm-thin-pool-not-supported-v1.toml"),
    ),
    (
        "efidisk0-zfs-1m-size",
        include_str!("../../quirks.d/efidisk0-zfs-1m-size.toml"),
    ),
];

pub struct QuirksDb {
    quirks: Vec<Quirk>,
}

impl QuirksDb {
    pub fn len(&self) -> usize {
        self.quirks.len()
    }
    pub fn is_empty(&self) -> bool {
        self.quirks.is_empty()
    }
    pub fn all(&self) -> &[Quirk] {
        &self.quirks
    }
    pub fn validate(&self) -> Result<(), String> {
        // Validate every record (already done at parse time per schema.rs).
        // Cross-record: unique IDs.
        let mut ids: Vec<&str> = self.quirks.iter().map(|q| q.id.as_str()).collect();
        ids.sort_unstable();
        for w in ids.windows(2) {
            if w[0] == w[1] {
                return Err(format!("duplicate quirk id: {}", w[0]));
            }
        }
        Ok(())
    }

    /// Match every quirk against the running system's DMI fingerprint plus
    /// runtime signals (cmdline, shim version, hypervisor).
    pub fn match_running_system(&self, ctx: &Context) -> Vec<QuirkMatchRecord> {
        self.match_with_results(ctx, &[])
    }

    /// Like `match_running_system` but also consults a slice of finished
    /// `DomainResult`s. Quirks with `requires_check_status` gates can refer
    /// to specific named checks (e.g. `storage-boot.lvm-thin-root` warn).
    pub fn match_with_results(
        &self,
        ctx: &Context,
        domain_results: &[DomainResult],
    ) -> Vec<QuirkMatchRecord> {
        let sys_vendor = ctx
            .read_trim("/sys/class/dmi/id/sys_vendor")
            .unwrap_or_default();
        let product_name = ctx
            .read_trim("/sys/class/dmi/id/product_name")
            .unwrap_or_default();
        let bios_vendor = ctx
            .read_trim("/sys/class/dmi/id/bios_vendor")
            .unwrap_or_default();
        let bios_version = ctx
            .read_trim("/sys/class/dmi/id/bios_version")
            .unwrap_or_default();
        let cmdline = ctx.read_to_string("/proc/cmdline").unwrap_or_default();
        let hypervisor = ctx
            .read_trim("/sys/hypervisor/type")
            .ok()
            .filter(|s| !s.is_empty());
        let shim_versions = collect_shim_versions(ctx);

        let mut out = Vec::new();
        for q in &self.quirks {
            let m = &q.matchspec;

            // Determine which match knobs are actually set (non-default).
            let has_dmi_constraint = m.dmi_sys_vendor.is_some()
                || m.dmi_product_name_pattern.is_some()
                || m.bios_vendor_pattern.is_some()
                || m.bios_version_min.is_some()
                || m.bios_version_max.is_some()
                || m.bios_version_range.is_some();
            let has_runtime_constraint = m.cmdline_contains.is_some()
                || m.shim_binary_version_pattern.is_some()
                || m.hypervisor.is_some()
                || !m.requires_check_status.is_empty();

            // Empty-match-block safety: if no constraints AND
            // require_runtime_signal isn't set, refuse to match (per the v0.7.4
            // pve1 audit, three quirks were matching every system because their
            // [match] block was empty).
            if !has_dmi_constraint && !has_runtime_constraint {
                continue;
            }
            // If `require_runtime_signal` is set, demand that at least one of
            // the runtime knobs is also satisfied.
            if m.require_runtime_signal && !has_runtime_constraint {
                continue;
            }

            // DMI checks
            if !match_field(&m.dmi_sys_vendor, &sys_vendor) {
                continue;
            }
            if !match_pattern(&m.dmi_product_name_pattern, &product_name) {
                continue;
            }
            if !match_pattern(&m.bios_vendor_pattern, &bios_vendor) {
                continue;
            }
            if !match_bios_version_range(&m.bios_version_min, &m.bios_version_max, &bios_version) {
                continue;
            }

            // Runtime checks
            if let Some(needle) = &m.cmdline_contains
                && !cmdline.contains(needle.as_str())
            {
                continue;
            }
            if let Some(pat) = &m.shim_binary_version_pattern {
                let re = match Regex::new(pat) {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                if !shim_versions.iter().any(|v| re.is_match(v)) {
                    continue;
                }
            }
            if let Some(want_h) = &m.hypervisor {
                let actual = hypervisor.as_deref().unwrap_or("none");
                if want_h != "*" && want_h != actual {
                    continue;
                }
            }

            // Domain-check gates
            let mut gates_ok = true;
            for gate in &m.requires_check_status {
                let actual = find_check_status(domain_results, &gate.check);
                let allowed = gate.status_in.iter().any(|s| {
                    Some(s.to_ascii_lowercase()) == actual.as_deref().map(str::to_ascii_lowercase)
                });
                if !allowed {
                    gates_ok = false;
                    break;
                }
            }
            if !gates_ok {
                continue;
            }

            let mut matched_on = Vec::new();
            if m.dmi_sys_vendor.is_some() {
                matched_on.push(format!("sys_vendor={}", sys_vendor));
            }
            if m.dmi_product_name_pattern.is_some() {
                matched_on.push(format!("product_name={}", product_name));
            }
            if m.bios_vendor_pattern.is_some() {
                matched_on.push(format!("bios_vendor={}", bios_vendor));
            }
            if m.bios_version_min.is_some() || m.bios_version_max.is_some() {
                matched_on.push(format!("bios_version={}", bios_version));
            }
            if m.cmdline_contains.is_some() {
                matched_on.push("cmdline match".to_string());
            }
            if m.shim_binary_version_pattern.is_some() {
                matched_on.push("shim version match".to_string());
            }
            if m.hypervisor.is_some() {
                matched_on.push(format!(
                    "hypervisor={}",
                    hypervisor.as_deref().unwrap_or("none")
                ));
            }

            out.push(QuirkMatchRecord {
                id: q.id.clone(),
                severity: q.severity.clone(),
                title: q.summary.title.clone(),
                one_line: q.summary.one_line.clone(),
                remediation_short: q.remediation.workaround.clone(),
                doc_url: q.doc_url.clone(),
                matched_on,
            });
        }
        out
    }
}

fn find_check_status(domain_results: &[DomainResult], fq_check: &str) -> Option<String> {
    // fq_check format: "domain.check-name" or just "check-name" — we search by
    // exact check.name match (which already contains the domain prefix).
    for d in domain_results {
        for c in &d.checks {
            if c.name == fq_check {
                return Some(format!("{:?}", c.status).to_ascii_lowercase());
            }
        }
    }
    None
}

fn collect_shim_versions(ctx: &Context) -> Vec<String> {
    let mut versions = Vec::new();
    for root in ["/boot/efi/EFI", "/boot/EFI", "/efi/EFI"] {
        let Ok(rd) = std::fs::read_dir(ctx.path(root)) else {
            continue;
        };
        for entry in rd.flatten() {
            let vendor_dir = entry.path();
            if !vendor_dir.is_dir() {
                continue;
            }
            for shim_name in ["shimx64.efi", "shimaa64.efi", "shim.efi"] {
                let p = vendor_dir.join(shim_name);
                if let Ok(bytes) = std::fs::read(&p) {
                    // shim embeds "Vendor Version: <vendor>=<x.y>" or "shim version <x.y>"
                    let s = String::from_utf8_lossy(&bytes);
                    for marker in ["shim version ", "Version: shim,"] {
                        if let Some(idx) = s.find(marker) {
                            let tail = &s[idx + marker.len()..];
                            let ver: String = tail
                                .chars()
                                .take_while(|c| c.is_ascii_digit() || *c == '.')
                                .collect();
                            if !ver.is_empty() {
                                versions.push(ver);
                            }
                        }
                    }
                }
            }
        }
    }
    versions
}

fn match_bios_version_range(min: &Option<String>, max: &Option<String>, actual: &str) -> bool {
    // Naive lexicographic compare suffices for the simple "X.Y" / "X.YY" cases
    // we currently model. Caller may upgrade to semver later.
    if let Some(lo) = min
        && actual.as_bytes() < lo.as_bytes()
    {
        return false;
    }
    if let Some(hi) = max
        && actual.as_bytes() > hi.as_bytes()
    {
        return false;
    }
    true
}

static GLOBAL_DB: OnceLock<QuirksDb> = OnceLock::new();

pub fn quirks_db() -> &'static QuirksDb {
    GLOBAL_DB.get_or_init(|| {
        let mut quirks = Vec::new();
        for (id, toml_text) in COMPILED_QUIRKS {
            match toml::from_str::<Quirk>(toml_text) {
                Ok(q) => quirks.push(q),
                Err(e) => {
                    eprintln!(
                        "lamboot-capcheck: failed to parse compiled-in quirk {}: {}",
                        id, e
                    );
                }
            }
        }
        QuirksDb { quirks }
    })
}

pub fn match_running_system(
    ctx: &Context,
    domain_results: &[DomainResult],
) -> Vec<QuirkMatchRecord> {
    quirks_db().match_with_results(ctx, domain_results)
}

fn match_field(expected: &Option<String>, actual: &str) -> bool {
    match expected {
        None => true,
        Some(e) if e == "*" || e.is_empty() => true,
        Some(e) => e == actual,
    }
}

fn match_pattern(pattern: &Option<String>, actual: &str) -> bool {
    match pattern {
        None => true,
        Some(p) if p == "*" || p.is_empty() || p == ".*" => true,
        Some(p) => match Regex::new(p) {
            Ok(re) => re.is_match(actual),
            Err(_) => false,
        },
    }
}
