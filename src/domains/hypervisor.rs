//! Domain 11: hypervisor - SMBIOS vs CPUID vs DMI three-way cross-check.

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, Status};

pub struct HypervisorDomain;

impl CapabilityDomain for HypervisorDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();

        let dmi_vendor = ctx
            .read_trim("/sys/class/dmi/id/sys_vendor")
            .ok()
            .unwrap_or_default();
        let dmi_product = ctx
            .read_trim("/sys/class/dmi/id/product_name")
            .ok()
            .unwrap_or_default();
        let hv_type = ctx
            .read_trim("/sys/hypervisor/type")
            .ok()
            .unwrap_or_default();
        let cpuinfo = ctx.read_to_string("/proc/cpuinfo").unwrap_or_default();
        let in_hv_flag = cpuinfo
            .lines()
            .filter(|l| l.starts_with("flags"))
            .any(|l| l.contains(" hypervisor "));

        let detected = classify(&dmi_vendor, &dmi_product, &hv_type, in_hv_flag);

        checks.push(
            CheckResult::pass(
                "hypervisor.identity",
                format!(
                    "Hypervisor detected: {}",
                    detected.as_deref().unwrap_or("none / bare metal")
                ),
            )
            .with_claim(json!({
                "dmi_sys_vendor": dmi_vendor,
                "dmi_product_name": dmi_product,
                "sys_hypervisor_type": hv_type,
                "cpuid_hypervisor_flag": in_hv_flag,
                "classified_as": detected,
            })),
        );

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::Hypervisor,
            status,
            checks,
        }
    }

    fn verify(&self, _ctx: &Context, _result: &mut DomainResult) {
        // v0.2: cross-check SMBIOS Type 1 Manufacturer vs CPUID 0x4000_0000 hypervisor leaf
    }
}

fn classify(vendor: &str, product: &str, hv: &str, cpuid_hv_flag: bool) -> Option<String> {
    let v = vendor.to_ascii_lowercase();
    let p = product.to_ascii_lowercase();
    if v.contains("qemu") || p.contains("qemu") {
        return Some("kvm-qemu".into());
    }
    if v.contains("vmware") || p.contains("vmware") {
        return Some("vmware".into());
    }
    if v.contains("microsoft") || p.contains("virtual machine") {
        return Some("hyper-v".into());
    }
    if !hv.is_empty() {
        return Some(hv.to_string());
    }
    if cpuid_hv_flag {
        return Some("unknown-hypervisor (cpuid flag set)".into());
    }
    None
}
