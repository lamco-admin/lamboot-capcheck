//! Capability domains — the 12 modules covering firmware-id, secure-boot,
//! TPM, etc. (per SDS-8 §6).
//!
//! Each domain implements `CapabilityDomain` with two phases:
//!  1. `discover` — read what the firmware/sysfs claims, no probes
//!  2. `verify`   — exercise the claims; mutate the DomainResult in place
//!
//! Domains MUST be independent of each other; the orchestrator may execute
//! them in parallel. Cross-domain knowledge flows through the final
//! `CapcheckReport` (after all domains complete), not at probe time.

use crate::ctx::Context;
use crate::report::{DomainName, DomainResult};

pub mod acpi;
pub mod boot_mode;
pub mod cpu_platform;
pub mod dmi_quirks;
pub mod firmware_id;
pub mod hypervisor;
pub mod network_boot;
pub mod secure_boot;
pub mod shim_mok;
pub mod storage_boot;
pub mod tpm2;
pub mod uefi_runtime;

pub trait CapabilityDomain {
    /// Read-only discovery phase. MUST complete without writes.
    fn discover(&self, ctx: &Context) -> DomainResult;
    /// Verification probes. MAY perform NVRAM writes only when ctx.invasive=true.
    fn verify(&self, ctx: &Context, result: &mut DomainResult);
}

/// Dispatch a DomainName to its concrete implementation.
pub fn dispatch(name: DomainName) -> Box<dyn CapabilityDomain> {
    use DomainName as D;
    match name {
        D::FirmwareId => Box::new(firmware_id::FirmwareIdDomain),
        D::UefiRuntime => Box::new(uefi_runtime::UefiRuntimeDomain),
        D::SecureBoot => Box::new(secure_boot::SecureBootDomain),
        D::ShimMok => Box::new(shim_mok::ShimMokDomain),
        D::Tpm => Box::new(tpm2::Tpm2Domain),
        D::BootMode => Box::new(boot_mode::BootModeDomain),
        D::StorageBoot => Box::new(storage_boot::StorageBootDomain),
        D::Acpi => Box::new(acpi::AcpiDomain),
        D::CpuPlatform => Box::new(cpu_platform::CpuPlatformDomain),
        D::NetworkBoot => Box::new(network_boot::NetworkBootDomain),
        D::Hypervisor => Box::new(hypervisor::HypervisorDomain),
        D::DmiQuirks => Box::new(dmi_quirks::DmiQuirksDomain),
    }
}
