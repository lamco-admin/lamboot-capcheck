//! Domain 5: TPM 2.0 - presence + GetCapability + PCR 0-7 read.
//!
//! Pure-Rust narrow TPM2 client. No `tss-esapi` C dep. Covers exactly the
//! two commands an auditor needs:
//!
//!   - TPM2_GetCapability(PROPERTIES_FIXED) - manufacturer, family,
//!     revision, max command size, supported algorithms, supported PCR banks
//!   - TPM2_PCR_Read(SHA-256, PCRs 0..7) - boot measurement state
//!
//! Reference: TCG TPM 2.0 Library Part 3 (Commands) §17.1, §22.4.
//!
//! Wire format:
//!   command/response begin with a 10-byte header:
//!     u16 tag
//!     u32 size (total command/response including header)
//!     u32 command_code / response_code
//!
//! Read/write is via /dev/tpmrm0 (resource manager, kernel multiplexes
//! sessions) or /dev/tpm0 (raw access). We prefer tpmrm0 - same file
//! descriptor semantics, kernel reserves TPM resources, doesn't block us
//! out of in-progress sessions.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;

use serde_json::json;

use super::CapabilityDomain;
use crate::ctx::{Context, ContextMode};
use crate::report::{CheckResult, DomainName, DomainResult, Status};

pub struct Tpm2Domain;

// ── Wire constants ─────────────────────────────────────────────────────

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_CC_GET_CAPABILITY: u32 = 0x0000_017A;
const TPM_CC_PCR_READ: u32 = 0x0000_017E;
const TPM_CAP_TPM_PROPERTIES: u32 = 0x00000006;
const TPM_CAP_PCRS: u32 = 0x00000005;
const TPM_PT_FAMILY_INDICATOR: u32 = 0x100;
const TPM_PT_LEVEL: u32 = 0x101;
const TPM_PT_REVISION: u32 = 0x102;
const TPM_PT_MANUFACTURER: u32 = 0x105;
const TPM_PT_VENDOR_STRING_1: u32 = 0x106;
const TPM_PT_VENDOR_TPM_TYPE: u32 = 0x10a;
const TPM_PT_MAX_COMMAND_SIZE: u32 = 0x011e;
const TPM_ALG_SHA1: u16 = 0x0004;
const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_SHA384: u16 = 0x000C;
const TPM_ALG_SHA512: u16 = 0x000D;
const TPM_ALG_SM3_256: u16 = 0x0012;

impl CapabilityDomain for Tpm2Domain {
    fn discover(&self, ctx: &Context) -> DomainResult {
        let mut checks = Vec::new();
        let tpmrm0 = ctx.path("/dev/tpmrm0");
        let tpm0 = ctx.path("/dev/tpm0");
        let tpmrm_present = tpmrm0.exists();
        let tpm0_present = tpm0.exists();

        if !tpmrm_present && !tpm0_present {
            checks.push(CheckResult::skip(
                "tpm.presence",
                "No TPM device found (no /dev/tpm* present)",
            ));
            return DomainResult {
                name: DomainName::Tpm,
                status: Status::Skip,
                checks,
            };
        }

        // /sys/class/tpm/tpm* - kernel-side TPM info
        let mut tpms: Vec<String> = Vec::new();
        let mut tpm_versions: Vec<String> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(ctx.path("/sys/class/tpm")) {
            for e in rd.flatten() {
                if let Some(n) = e.file_name().to_str() {
                    tpms.push(n.to_string());
                    // Read tpm_version_major if present
                    let vp = ctx.path(format!("/sys/class/tpm/{}/tpm_version_major", n));
                    if let Ok(s) = std::fs::read_to_string(&vp) {
                        tpm_versions.push(s.trim().to_string());
                    }
                }
            }
        }
        checks.push(
            CheckResult::pass(
                "tpm.presence",
                format!(
                    "TPM device(s) present: tpmrm0={}, tpm0={}, /sys/class/tpm/={:?}, versions={:?}",
                    tpmrm_present, tpm0_present, tpms, tpm_versions
                ),
            )
            .with_claim(json!({
                "tpmrm0": tpmrm_present,
                "tpm0": tpm0_present,
                "sysfs_tpms": tpms,
                "tpm_version_major": tpm_versions,
            })),
        );

        let status = Status::worst_of(checks.iter().map(|c| c.status));
        DomainResult {
            name: DomainName::Tpm,
            status,
            checks,
        }
    }

    fn verify(&self, ctx: &Context, result: &mut DomainResult) {
        // Offline-bundle mode can't talk to the TPM.
        if ctx.mode == ContextMode::Offline {
            result.checks.push(CheckResult::skip(
                "tpm.get-capability",
                "TPM probe skipped in --offline-bundle mode",
            ));
            return;
        }

        let tpm_path = ctx.path("/dev/tpmrm0");
        if !tpm_path.exists() {
            return;
        }

        // ── TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, MANUFACTURER, 4) ──
        match tpm2_get_properties(&tpm_path) {
            Ok(props) => {
                result.checks.push(
                    CheckResult::pass(
                        "tpm.get-capability",
                        format!(
                            "TPM2_GetCapability OK - manufacturer: {}, family: {}, revision: {}",
                            props.manufacturer.as_deref().unwrap_or("?"),
                            props.family.as_deref().unwrap_or("?"),
                            props
                                .revision
                                .map_or_else(|| "?".to_string(), |r| format!("{:#x}", r)),
                        ),
                    )
                    .with_verification(json!({
                        "method": "TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)",
                        "manufacturer": props.manufacturer,
                        "family": props.family,
                        "revision": props.revision,
                        "vendor_string": props.vendor_string,
                        "max_command_size": props.max_command_size,
                    })),
                );
            }
            Err(e) => {
                result.checks.push(
                    tpm_failure("tpm.get-capability", "TPM2_GetCapability", &e)
                        .with_verification(json!({ "error": e.to_string() })),
                );
                return; // skip subsequent probes
            }
        }

        // ── TPM2_GetCapability(TPM_CAP_PCRS) - supported PCR banks ──
        match tpm2_get_pcr_banks(&tpm_path) {
            Ok(banks) => {
                let bank_labels: Vec<&'static str> = banks.iter().map(|a| alg_label(*a)).collect();
                result.checks.push(
                    CheckResult::pass(
                        "tpm.pcr-banks",
                        format!("Supported PCR banks: {}", bank_labels.join(", ")),
                    )
                    .with_verification(json!({
                        "method": "TPM2_GetCapability(TPM_CAP_PCRS)",
                        "banks": bank_labels,
                    })),
                );
            }
            Err(e) => {
                result
                    .checks
                    .push(tpm_failure("tpm.pcr-banks", "TPM2_GetCapability(PCRS)", &e));
            }
        }

        // ── TPM2_PCR_Read(SHA-256, PCRs 0..7) ──
        match tpm2_pcr_read_0_to_7(&tpm_path) {
            Ok(pcrs) => {
                let hex_lines: Vec<String> = pcrs
                    .iter()
                    .enumerate()
                    .map(|(i, b)| format!("PCR{}: {}", i, hex::encode(b)))
                    .collect();
                result.checks.push(
                    CheckResult::pass(
                        "tpm.pcr-read",
                        format!("Read {} PCRs in SHA-256 bank successfully", pcrs.len()),
                    )
                    .with_verification(json!({
                        "method": "TPM2_PCR_Read(SHA-256, 0..7)",
                        "pcrs_hex": hex_lines,
                    })),
                );
            }
            Err(e) => {
                result
                    .checks
                    .push(tpm_failure("tpm.pcr-read", "TPM2_PCR_Read", &e));
            }
        }

        result.status = Status::worst_of(result.checks.iter().map(|c| c.status));
    }
}

/// The device is root-only on most systems. A caller who can't open it hasn't
/// found a TPM fault, so that's a skip like the other unreadable inputs.
fn tpm_failure(name: &str, command: &str, e: &std::io::Error) -> CheckResult {
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        return CheckResult::skip(
            name,
            "Can't read /dev/tpmrm0 (permission denied). Run as root to query the TPM",
        );
    }
    CheckResult::error(name, format!("{command} failed: {e}"))
}

// ── Tiny client ────────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct TpmProperties {
    manufacturer: Option<String>,
    family: Option<String>,
    revision: Option<u32>,
    vendor_string: Option<String>,
    max_command_size: Option<u32>,
}

fn alg_label(alg: u16) -> &'static str {
    match alg {
        TPM_ALG_SHA1 => "SHA-1",
        TPM_ALG_SHA256 => "SHA-256",
        TPM_ALG_SHA384 => "SHA-384",
        TPM_ALG_SHA512 => "SHA-512",
        TPM_ALG_SM3_256 => "SM3-256",
        _ => "(other)",
    }
}

fn tpm2_send(path: &std::path::Path, cmd: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc_o_cloexec())
        .open(path)?;
    f.write_all(cmd)?;
    let mut buf = vec![0u8; 4096];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn libc_o_cloexec() -> i32 {
    // O_CLOEXEC value, hardcoded to avoid a libc crate dep for one constant.
    0o2000000
}

fn tpm2_get_properties(path: &std::path::Path) -> std::io::Result<TpmProperties> {
    // Build a single TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES, FAMILY, 16) call;
    // 16 properties is enough to capture everything we need below.
    let mut cmd = Vec::with_capacity(22);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&22u32.to_be_bytes()); // size
    cmd.extend_from_slice(&TPM_CC_GET_CAPABILITY.to_be_bytes());
    cmd.extend_from_slice(&TPM_CAP_TPM_PROPERTIES.to_be_bytes());
    cmd.extend_from_slice(&TPM_PT_FAMILY_INDICATOR.to_be_bytes());
    cmd.extend_from_slice(&16u32.to_be_bytes()); // property count

    let resp = tpm2_send(path, &cmd)?;
    let mut props = TpmProperties::default();
    if resp.len() < 10 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "TPM response too short",
        ));
    }
    // header: tag(2) + size(4) + rc(4)
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc != 0 {
        return Err(std::io::Error::other(format!("TPM returned rc={:#x}", rc)));
    }
    if resp.len() < 19 {
        return Ok(props);
    }
    // moreData (1 byte) + capability (4) + propertyCount (4)
    let prop_count = u32::from_be_bytes([resp[15], resp[16], resp[17], resp[18]]) as usize;
    let mut off = 19;
    for _ in 0..prop_count {
        if off + 8 > resp.len() {
            break;
        }
        let prop = u32::from_be_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]]);
        let val = u32::from_be_bytes([resp[off + 4], resp[off + 5], resp[off + 6], resp[off + 7]]);
        match prop {
            TPM_PT_FAMILY_INDICATOR => props.family = Some(u32_to_ascii_string(val)),
            TPM_PT_LEVEL => {}
            TPM_PT_REVISION => props.revision = Some(val),
            TPM_PT_MANUFACTURER => props.manufacturer = Some(u32_to_ascii_string(val)),
            TPM_PT_VENDOR_STRING_1 => props.vendor_string = Some(u32_to_ascii_string(val)),
            TPM_PT_VENDOR_TPM_TYPE => {}
            TPM_PT_MAX_COMMAND_SIZE => props.max_command_size = Some(val),
            _ => {}
        }
        off += 8;
    }
    Ok(props)
}

fn u32_to_ascii_string(v: u32) -> String {
    let mut s = String::new();
    for shift in [24, 16, 8, 0] {
        let b = ((v >> shift) & 0xFF) as u8;
        if b == 0 {
            break;
        }
        if (32..=126).contains(&b) {
            s.push(b as char);
        }
    }
    s
}

fn tpm2_get_pcr_banks(path: &std::path::Path) -> std::io::Result<Vec<u16>> {
    let mut cmd = Vec::with_capacity(22);
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    cmd.extend_from_slice(&22u32.to_be_bytes()); // size
    cmd.extend_from_slice(&TPM_CC_GET_CAPABILITY.to_be_bytes());
    cmd.extend_from_slice(&TPM_CAP_PCRS.to_be_bytes());
    cmd.extend_from_slice(&0u32.to_be_bytes()); // property = 0
    cmd.extend_from_slice(&16u32.to_be_bytes()); // count

    let resp = tpm2_send(path, &cmd)?;
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc != 0 {
        return Err(std::io::Error::other(format!("TPM returned rc={:#x}", rc)));
    }
    // skip 10 byte header + 1 byte moreData + 4 byte capability + 4 byte count
    let mut banks = Vec::new();
    if resp.len() < 19 {
        return Ok(banks);
    }
    let count = u32::from_be_bytes([resp[15], resp[16], resp[17], resp[18]]) as usize;
    let mut off = 19;
    for _ in 0..count {
        if off + 6 > resp.len() {
            break;
        }
        let alg = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let bitmap_size = resp[off + 2] as usize; // TPMS_PCR_SELECTION.sizeofSelect is 1 byte
        banks.push(alg);
        off += 3 + bitmap_size; // alg(2) + size(1) + bitmap(N)
    }
    Ok(banks)
}

fn tpm2_pcr_read_0_to_7(path: &std::path::Path) -> std::io::Result<Vec<Vec<u8>>> {
    // PCR selection: SHA-256 bank, PCRs 0..7 -> bitmap byte 0 = 0xFF
    let mut cmd = Vec::new();
    cmd.extend_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
    // size will be patched below
    cmd.extend_from_slice(&0u32.to_be_bytes());
    cmd.extend_from_slice(&TPM_CC_PCR_READ.to_be_bytes());
    // TPML_PCR_SELECTION: count(4) + selections
    cmd.extend_from_slice(&1u32.to_be_bytes()); // count = 1 selection
    // TPMS_PCR_SELECTION: hash(2) + sizeOfSelect(1) + pcrSelect(sizeOfSelect)
    cmd.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    cmd.push(3); // sizeOfSelect = 3 (covers PCR 0..23)
    cmd.push(0xFF); // PCR 0..7
    cmd.push(0x00);
    cmd.push(0x00);

    let size = u32::try_from(cmd.len()).unwrap_or(0);
    cmd[2..6].copy_from_slice(&size.to_be_bytes());

    let resp = tpm2_send(path, &cmd)?;
    if resp.len() < 10 {
        return Err(std::io::Error::other("response too short"));
    }
    let rc = u32::from_be_bytes([resp[6], resp[7], resp[8], resp[9]]);
    if rc != 0 {
        return Err(std::io::Error::other(format!("TPM returned rc={:#x}", rc)));
    }
    // Response: header(10) + pcrUpdateCounter(4) + TPML_PCR_SELECTION + TPML_DIGEST
    if resp.len() < 14 + 4 {
        return Err(std::io::Error::other("response missing PCR data"));
    }
    let mut off = 14; // skip 10-byte header + 4-byte pcrUpdateCounter
    // TPML_PCR_SELECTION: count(4) + entries
    let sel_count = u32::from_be_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]]);
    off += 4;
    for _ in 0..sel_count {
        // hash(2) + sizeOfSelect(1) + bitmap
        if off + 3 > resp.len() {
            return Err(std::io::Error::other("truncated selection"));
        }
        let sz = resp[off + 2] as usize;
        off += 3 + sz;
    }
    // TPML_DIGEST: count(4) + digests
    if off + 4 > resp.len() {
        return Err(std::io::Error::other("missing digest count"));
    }
    let digest_count =
        u32::from_be_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]]) as usize;
    off += 4;
    let mut digests = Vec::with_capacity(digest_count);
    for _ in 0..digest_count {
        if off + 2 > resp.len() {
            break;
        }
        let dsz = u16::from_be_bytes([resp[off], resp[off + 1]]) as usize;
        off += 2;
        if off + dsz > resp.len() {
            break;
        }
        digests.push(resp[off..off + dsz].to_vec());
        off += dsz;
    }
    Ok(digests)
}
