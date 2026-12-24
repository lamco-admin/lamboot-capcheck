//! Builders for the firmware-shaped inputs the boot-mode, network-boot and
//! shim-mok checks read: efivarfs files, EFI_LOAD_OPTION records and shim
//! binaries. They produce real byte layouts so a test fails when a decoder
//! reads the wrong field, which a text fixture can't show.

#![allow(dead_code, reason = "each test crate uses a different subset")]
#![expect(clippy::unwrap_used, reason = "test helpers")]

use std::path::{Path, PathBuf};

pub(crate) const EFI_GLOBAL_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// efivarfs prefixes every value with its 4-byte attributes (NV|BS|RT).
pub(crate) fn write_efivar(root: &Path, name: &str, guid: &str, payload: &[u8]) {
    let path = root
        .join("sys/firmware/efi/efivars")
        .join(format!("{name}-{guid}"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut bytes = vec![0x07, 0, 0, 0];
    bytes.extend_from_slice(payload);
    std::fs::write(path, bytes).unwrap();
}

pub(crate) fn le16(values: &[u16]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

pub(crate) fn write_file(root: &Path, rel: &str, bytes: &[u8]) -> PathBuf {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
    path
}

/// A device path node: type, subtype, little-endian length, data.
fn node(kind: u8, sub: u8, data: &[u8]) -> Vec<u8> {
    let len = u16::try_from(data.len() + 4).unwrap();
    let mut out = vec![kind, sub];
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(data);
    out
}

pub(crate) fn mac_node(mac: [u8; 6]) -> Vec<u8> {
    let mut data = mac.to_vec();
    data.resize(32, 0);
    data.push(1);
    node(3, 0x0b, &data)
}

pub(crate) fn ipv4_node() -> Vec<u8> {
    node(3, 0x0c, &[0u8; 23])
}

pub(crate) fn ipv6_node() -> Vec<u8> {
    node(3, 0x0d, &[0u8; 56])
}

pub(crate) fn uri_node(uri: &str) -> Vec<u8> {
    node(3, 0x18, uri.as_bytes())
}

pub(crate) fn file_node(path: &str) -> Vec<u8> {
    let mut data: Vec<u8> = path.encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&[0, 0]);
    node(4, 0x04, &data)
}

pub(crate) fn end_node() -> Vec<u8> {
    node(0x7f, 0xff, &[])
}

/// An EFI_LOAD_OPTION: attributes u32, file path list length u16, a
/// NUL-terminated UTF-16LE description, the device path list, optional data.
pub(crate) fn load_option(
    description: &str,
    device_path: &[Vec<u8>],
    optional_data: &[u8],
) -> Vec<u8> {
    let mut path: Vec<u8> = device_path.concat();
    path.extend_from_slice(&end_node());
    let mut out = 1u32.to_le_bytes().to_vec();
    out.extend_from_slice(&u16::try_from(path.len()).unwrap().to_le_bytes());
    for unit in description.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&path);
    out.extend_from_slice(optional_data);
    out
}

pub(crate) fn write_boot_option(root: &Path, number: u16, option: &[u8]) {
    write_efivar(root, &format!("Boot{number:04X}"), EFI_GLOBAL_GUID, option);
}

/// A network interface as /sys/class/net shows it.
pub(crate) fn write_net_device(root: &Path, name: &str, mac: &str) {
    write_file(root, &format!("sys/class/net/{name}/type"), b"1\n");
    write_file(
        root,
        &format!("sys/class/net/{name}/address"),
        format!("{mac}\n").as_bytes(),
    );
    write_file(root, &format!("sys/class/net/{name}/operstate"), b"up\n");
}

/// Enough of a shim binary for the version and SBAT scrapers: padding, the
/// `$Version: x $` marker shim's build embeds, and the `.sbat` section text.
/// `extra` varies the bytes so two copies can have different hashes.
pub(crate) fn fake_shim(version: &str, extra: &str) -> Vec<u8> {
    let mut out = b"MZ\0\0".to_vec();
    out.extend_from_slice(&[0u8; 64]);
    out.extend_from_slice(format!("$Version: {version} $\0").as_bytes());
    out.extend_from_slice(extra.as_bytes());
    out.extend_from_slice(
        b"\0sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\n\
          shim,4,UEFI shim,shim,1,https://github.com/rhboot/shim\n",
    );
    out
}
