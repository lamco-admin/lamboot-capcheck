//! Layer 2: recommend lamboot-install flags based on a finished CapcheckReport.

use crate::report::CapcheckReport;

/// Derive recommended `lamboot-install` flags from a report.
/// Returns the flags in the form they'd appear on the command line.
pub fn derive(report: &CapcheckReport) -> Vec<String> {
    let mut flags = Vec::new();

    // Secure Boot enrolled → recommend signed-shim path
    if report
        .domains
        .iter()
        .find(|d| d.name == crate::DomainName::SecureBoot)
        .is_some_and(|d| {
            d.checks.iter().any(|c| {
                c.name == "secure-boot.setup-mode"
                    && c.claim
                        .get("setup_mode")
                        .and_then(serde_json::Value::as_u64)
                        .is_some_and(|n| n == 0)
            })
        })
    {
        flags.push("--use-signed-shim".into());
    }

    // TPM 2.0 present → recommend tpm2-measure
    if report
        .domains
        .iter()
        .find(|d| d.name == crate::DomainName::Tpm)
        .is_some_and(|d| d.status == crate::report::Status::Pass)
    {
        flags.push("--tpm2-measure".into());
    }

    // Hypervisor → recommend --vm-friendly
    if report.system.hypervisor.is_some() {
        flags.push("--vm-friendly".into());
    }

    // Any critical quirks → --safe-mode
    if report
        .quirks_matched
        .iter()
        .any(|q| q.severity == "critical")
    {
        flags.push("--safe-mode".into());
    }

    // ESP free space below threshold → --aggressive-cleanup
    if report.domains.iter().any(|d| {
        d.checks.iter().any(|c| {
            c.name == "storage-boot.esp-free-space" && c.status == crate::report::Status::Warn
        })
    }) {
        flags.push("--aggressive-cleanup".into());
    }

    flags
}
