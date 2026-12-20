//! `lamboot-capcheck` - firmware/BIOS capability detection + verification.
//!
//! A vendor-neutral library + CLI that probes a host's firmware/platform across
//! many boot-relevant domains (Secure Boot, shim/MOK, TPM2, ACPI, UEFI runtime,
//! boot mode, storage, CPU/platform, and more), cross-references a curated
//! quirks database, and emits human, markdown, or JUnit-XML reports.
//!
//! The companion binary at `src/bin/lamboot-capcheck.rs` drives the CLI; other
//! tools can consume this crate as a library to embed capability probing. See
//! `ROADMAP.md` for scope and direction.

#![deny(rustdoc::broken_intra_doc_links)]
// Doc comments intentionally contain <PATH> placeholders and JUnit XML examples.
#![allow(rustdoc::invalid_html_tags)]

pub mod baseline;
pub mod cli;
pub mod config;
pub mod ctx;
pub mod domains;
pub mod error;
pub mod evidence_bundle;
pub mod help;
pub mod output;
pub mod plugins;
pub mod quirks;
pub mod redact;
pub mod report;
pub mod snapshot;
pub mod verify;

#[cfg(feature = "lamboot-integration")]
pub mod lamboot;

pub use ctx::{Context, OfflineBundle, SystemContext, TargetRoot};
pub use error::{CapcheckError, Result};
pub use report::{
    CapcheckReport, CheckResult, DomainName, DomainResult, ReportSummary, Severity, Status,
};

use chrono::Utc;

/// Run all 12 domains in discover + verify mode.
pub fn audit(ctx: &Context) -> Result<CapcheckReport> {
    run_with_selection(ctx, &all_domain_names(), Mode::DiscoverAndVerify, 1)
}

/// Like `audit` but uses `threads` worker threads to run independent
/// domains in parallel. `threads=1` is identical to `audit`.
pub fn audit_parallel(ctx: &Context, threads: usize) -> Result<CapcheckReport> {
    run_with_selection(ctx, &all_domain_names(), Mode::DiscoverAndVerify, threads)
}

/// Run only the discovery phase across the listed domains.
pub fn discover_only(ctx: &Context, domains: &[DomainName]) -> Result<CapcheckReport> {
    run_with_selection(ctx, domains, Mode::DiscoverOnly, 1)
}

/// Run discovery + verification across the listed domains.
pub fn verify_only(ctx: &Context, domains: &[DomainName]) -> Result<CapcheckReport> {
    run_with_selection(ctx, domains, Mode::DiscoverAndVerify, 1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    DiscoverOnly,
    DiscoverAndVerify,
}

fn all_domain_names() -> Vec<DomainName> {
    use DomainName as D;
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
}

fn run_with_selection(
    ctx: &Context,
    domains: &[DomainName],
    mode: Mode,
    threads: usize,
) -> Result<CapcheckReport> {
    let started_at = Utc::now();
    let threads = threads.clamp(1, 8);

    let domain_results: Vec<DomainResult> = if threads == 1 {
        domains
            .iter()
            .map(|&name| run_one_domain(ctx, name, mode))
            .collect()
    } else {
        run_parallel(ctx, domains, mode, threads)?
    };

    let quirks_matched = quirks::match_running_system(ctx, &domain_results);
    let summary = ReportSummary::from_results(&domain_results, &quirks_matched);

    Ok(CapcheckReport {
        schema_version: report::CURRENT_SCHEMA_VERSION,
        capcheck_version: env!("CARGO_PKG_VERSION").to_string(),
        lamboot_tools_umbrella_version: env!("CARGO_PKG_VERSION").to_string(),
        generated_at: started_at,
        system: ctx.system_summary(),
        domains: domain_results,
        quirks_matched,
        summary,
        command: None,
    })
}

fn run_one_domain(ctx: &Context, name: DomainName, mode: Mode) -> DomainResult {
    let domain = domains::dispatch(name);
    let mut result = domain.discover(ctx);
    if mode == Mode::DiscoverAndVerify {
        domain.verify(ctx, &mut result);
    }
    result
}

fn run_parallel(
    ctx: &Context,
    domains: &[DomainName],
    mode: Mode,
    threads: usize,
) -> Result<Vec<DomainResult>> {
    use std::sync::{Arc, Mutex, PoisonError};

    let queue: Arc<Mutex<Vec<(usize, DomainName)>>> = Arc::new(Mutex::new(
        domains.iter().copied().enumerate().rev().collect(),
    ));
    let results: Arc<Mutex<Vec<Option<DomainResult>>>> =
        Arc::new(Mutex::new(vec![None; domains.len()]));

    std::thread::scope(|s| {
        for _ in 0..threads {
            let queue = Arc::clone(&queue);
            let results = Arc::clone(&results);
            s.spawn(move || {
                loop {
                    // A worker that panicked leaves plain data behind, so a poisoned lock
                    // is still usable; the missing result is reported below.
                    let next = queue.lock().unwrap_or_else(PoisonError::into_inner).pop();
                    let Some((idx, name)) = next else {
                        return;
                    };
                    let r = run_one_domain(ctx, name, mode);
                    results.lock().unwrap_or_else(PoisonError::into_inner)[idx] = Some(r);
                }
            });
        }
    });

    let mut out = results.lock().unwrap_or_else(PoisonError::into_inner);
    out.iter_mut()
        .map(|slot| {
            slot.take().ok_or_else(|| CapcheckError::Internal {
                detail: "a worker thread ended without reporting its domain".to_string(),
            })
        })
        .collect()
}
