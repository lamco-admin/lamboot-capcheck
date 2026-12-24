//! Domain 10: network-boot - PXE/HTTP boot capability + real device list +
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

        // Boot#### variables are EFI_LOAD_OPTION records, so the text to match
        // is the UTF-16LE description and the device path nodes, not the bytes.
        let mut pxev4 = 0usize;
        let mut pxev6 = 0usize;
        let mut httpv4 = 0usize;
        let mut httpv6 = 0usize;
        let mut mac_matched = Vec::new();

        let mut variables: Vec<_> = std::fs::read_dir(ctx.path("/sys/firmware/efi/efivars"))
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| boot_entry_name(&e.file_name().to_string_lossy()).is_some())
            .collect();
        variables.sort_by_key(std::fs::DirEntry::file_name);
        for e in variables {
            let file_name = e.file_name().to_string_lossy().to_string();
            let Some(name) = boot_entry_name(&file_name) else {
                continue;
            };
            let Ok(bytes) = std::fs::read(e.path()) else {
                continue;
            };
            let Some(option) = parse_load_option(&bytes) else {
                continue;
            };
            let words = option.description.to_ascii_lowercase();
            let has_v4 = words.contains("ipv4")
                || words.contains("pxev4")
                || words.contains("httpv4")
                || option.has_node(NODE_IPV4);
            let has_v6 = words.contains("ipv6")
                || words.contains("pxev6")
                || words.contains("httpv6")
                || option.has_node(NODE_IPV6);
            let has_pxe = words.contains("pxe");
            let has_http = words.contains("http") || option.has_node(NODE_URI);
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
            for dev in &net_devs {
                let mac_compact: String = dev.mac.replace([':', '-'], "").to_ascii_lowercase();
                if mac_compact.is_empty() {
                    continue;
                }
                if option.mentions_mac(&mac_compact, &words) {
                    mac_matched.push(format!("{} \u{2194} {}", name, dev.name));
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

/// Device path node types and subtypes (UEFI spec 10.3): messaging nodes for
/// MAC, IPv4, IPv6 and URI addresses.
const NODE_MAC: (u8, u8) = (3, 0x0b);
const NODE_IPV4: (u8, u8) = (3, 0x0c);
const NODE_IPV6: (u8, u8) = (3, 0x0d);
const NODE_URI: (u8, u8) = (3, 0x18);

/// "Boot0004" from "Boot0004-8be4df61-...", or None for any other variable
/// (BootOrder, BootCurrent, BootOptionSupport).
fn boot_entry_name(file_name: &str) -> Option<&str> {
    let head = file_name.get(..8)?;
    let digits = head.strip_prefix("Boot")?;
    (digits.bytes().all(|b| b.is_ascii_hexdigit()) && file_name.as_bytes().get(8) == Some(&b'-'))
        .then_some(head)
}

struct LoadOption<'a> {
    description: String,
    nodes: Vec<(u8, u8, &'a [u8])>,
}

impl LoadOption<'_> {
    fn has_node(&self, kind: (u8, u8)) -> bool {
        self.nodes.iter().any(|n| (n.0, n.1) == kind)
    }

    /// Whether this entry names the interface: a MAC device path node holding
    /// its address, or the address written in the description ("MAC:BC24...").
    fn mentions_mac(&self, mac_compact: &str, lower_description: &str) -> bool {
        let wanted = hex::decode(mac_compact).unwrap_or_default();
        let in_node = !wanted.is_empty()
            && self
                .nodes
                .iter()
                .any(|n| (n.0, n.1) == NODE_MAC && n.2.starts_with(&wanted));
        in_node || lower_description.contains(mac_compact)
    }
}

/// Parse an efivarfs Boot#### file: 4 attribute bytes, then an EFI_LOAD_OPTION
/// (attributes u32, file path list length u16, NUL-terminated UTF-16LE
/// description, the device path list). Returns None when a length doesn't fit
/// the data; a device path list that goes bad part-way keeps the nodes before it.
fn parse_load_option(bytes: &[u8]) -> Option<LoadOption<'_>> {
    let option = bytes.get(4..)?;
    let path_len = usize::from(u16::from_le_bytes([*option.get(4)?, *option.get(5)?]));
    let after_header = option.get(6..)?;
    let mut units = Vec::new();
    let mut description_bytes = 0;
    for pair in after_header.as_chunks::<2>().0 {
        description_bytes += 2;
        let unit = u16::from_le_bytes(*pair);
        if unit == 0 {
            let path = after_header.get(description_bytes..)?.get(..path_len)?;
            return Some(LoadOption {
                description: String::from_utf16_lossy(&units),
                nodes: device_path_nodes(path),
            });
        }
        units.push(unit);
    }
    None
}

fn device_path_nodes(path: &[u8]) -> Vec<(u8, u8, &[u8])> {
    let mut nodes = Vec::new();
    let mut rest = path;
    while let [kind, sub, len_lo, len_hi, ..] = *rest {
        let len = usize::from(u16::from_le_bytes([len_lo, len_hi]));
        if len < 4 || len > rest.len() || (kind, sub) == (0x7f, 0xff) {
            break;
        }
        nodes.push((kind, sub, &rest[4..len]));
        rest = &rest[len..];
    }
    nodes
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
