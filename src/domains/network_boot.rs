//! Domain 10: network-boot — PXE/HTTP boot capability + real device list +
//! Boot#### MAC correlation.

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::Context;
use crate::report::{CheckResult, DomainName, DomainResult, Status};

pub struct NetworkBootDomain;

impl CapabilityDomain for NetworkBootDomain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();

        // Real device list
        let net_devs = enumerate_net_devices(ctx);
        checks.push(
            CheckResult::pass(
                "network-boot.devices",
                format!(
                    "{} network device(s): {}",
                    net_devs.len(),
                    net_devs
                        .iter()
                        .map(|d| format!("{} ({})", d.name, d.mac))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .with_claim(json!({ "devices": net_devs })),
        );

        if !ctx.exists("/sys/firmware/efi/efivars") {
            checks.push(CheckResult::skip(
                "network-boot.capability",
                "PXE/HTTP boot capability not applicable on BIOS systems",
            ));
            return DomainResult {
                name: DomainName::NetworkBoot,
                status: Status::worst_of(checks.iter().map(|c| c.status)),
                checks,
            };
        }

        // Scan Boot#### entries for IPv4/IPv6/HTTP signatures and correlate to MACs
        let mut pxev4 = 0usize;
        let mut pxev6 = 0usize;
        let mut httpv4 = 0usize;
        let mut httpv6 = 0usize;
        let mut mac_matched = Vec::new();

        if let Ok(rd) = std::fs::read_dir(ctx.path("/sys/firmware/efi/efivars")) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !(name.starts_with("Boot") && name.len() > 8) {
                    continue;
                }
                if !name.as_bytes()[4..8].iter().all(u8::is_ascii_hexdigit) {
                    continue;
                }
                if let Ok(bytes) = std::fs::read(e.path()) {
                    let lower = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
                    let has_v4 = lower.contains("ipv4")
                        || lower.contains("pxev4")
                        || lower.contains("httpv4");
                    let has_v6 = lower.contains("ipv6")
                        || lower.contains("pxev6")
                        || lower.contains("httpv6");
                    let has_pxe = lower.contains("pxev4") || lower.contains("pxev6");
                    let has_http = lower.contains("httpv4")
                        || lower.contains("httpv6")
                        || lower.contains("uri");
                    if has_pxe && has_v4 {
                        pxev4 += 1;
                    }
                    if has_pxe && has_v6 {
                        pxev6 += 1;
                    }
                    if has_http && has_v4 {
                        httpv4 += 1;
                    }
                    if has_http && has_v6 {
                        httpv6 += 1;
                    }
                    // Look for MAC signature (UTF-16-ish in efibootmgr DevicePath text)
                    for dev in &net_devs {
                        let mac_compact: String =
                            dev.mac.replace([':', '-'], "").to_ascii_lowercase();
                        if !mac_compact.is_empty() && lower.contains(&mac_compact) {
                            mac_matched.push(format!("{} ↔ {}", name, dev.name));
                        }
                    }
                }
            }
        }

        checks.push(
            CheckResult::pass(
                "network-boot.capability",
                format!(
                    "PXEv4={} PXEv6={} HTTPv4={} HTTPv6={}",
                    pxev4, pxev6, httpv4, httpv6
                ),
            )
            .with_claim(json!({
                "pxev4_entries": pxev4,
                "pxev6_entries": pxev6,
                "httpv4_entries": httpv4,
                "httpv6_entries": httpv6,
                "mac_correlations": mac_matched,
            })),
        );

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::NetworkBoot,
            status,
            checks,
        }
    }

    fn verify(&self, _ctx: &Context, _result: &mut DomainResult) {
        // No active probe (would require actual DHCP/HTTP request which we don't
        // want to do as a side effect of `audit`).
    }
}

#[derive(Debug, serde::Serialize)]
struct NetDev {
    name: String,
    mac: String,
    operstate: String,
    speed: Option<String>,
    driver: Option<String>,
}

fn enumerate_net_devices(ctx: &Context) -> Vec<NetDev> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(ctx.path("/sys/class/net")) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // Skip loopback and /sys/class/net synthetic control files like
            // `bonding_masters`, `bridge_masters`, `*.json`, etc. A real
            // device has both an `address` file and a `type` file.
            if name == "lo" || !ctx.exists(format!("/sys/class/net/{}/type", name)) {
                continue;
            }
            let mac = ctx
                .read_trim(format!("/sys/class/net/{}/address", name))
                .unwrap_or_else(|_| String::new());
            let operstate = ctx
                .read_trim(format!("/sys/class/net/{}/operstate", name))
                .unwrap_or_else(|_| "unknown".into());
            let speed = ctx.read_trim(format!("/sys/class/net/{}/speed", name)).ok();
            let driver =
                std::fs::read_link(ctx.path(format!("/sys/class/net/{}/device/driver", name)))
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string()));
            out.push(NetDev {
                name,
                mac,
                operstate,
                speed,
                driver,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}
