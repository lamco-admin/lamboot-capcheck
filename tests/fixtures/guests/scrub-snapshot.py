#!/usr/bin/env python3
"""Copy a `lamboot-capcheck snapshot` directory and replace what identifies the machine.

usage: scrub-snapshot.py SNAPSHOT OUT HOST_NAME [--esp-guid GUID]...
                         [--machine-id HEX32] [--drop-mok-lists-containing TEXT]...

Every replacement is a fixed placeholder, so one value keeps one replacement
across all files and the checks that compare two files still compare them.
The script stops if a UUID is left that it has no placeholder for.
"""
import argparse
import re
import shutil
import sys
import uuid
from pathlib import Path

FIXED_SMBIOS = "00000000-0000-4000-8000-000000000001"
FIXED_ROOT = "00000000-0000-4000-8000-000000000002"
FIXED_ESP = "00000000-0000-4000-8000-000000000003"
FIXED_MACHINE_ID = "00000000000000000000000000000001"
FIXED_MAC = "02:00:00:00:00:01"
UUID_RE = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def mixed_endian(text: str) -> bytes:
    return uuid.UUID(text).bytes_le


def drop_mok_lists(data: bytes, needles: list[bytes]) -> bytes:
    """Remove EFI_SIGNATURE_LISTs that contain one of the needles (4-byte attribute prefix kept)."""
    out, body = data[:4], data[4:]
    off = 0
    while off + 28 <= len(body):
        size = int.from_bytes(body[off + 16 : off + 20], "little")
        if size < 28:
            break
        chunk = body[off : off + size]
        if not any(n in chunk for n in needles):
            out += chunk
        off += size
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot")
    ap.add_argument("out")
    ap.add_argument("host_name")
    ap.add_argument("--esp-guid", action="append", default=[])
    ap.add_argument("--machine-id", default=None)
    ap.add_argument("--drop-mok-lists-containing", action="append", default=[])
    a = ap.parse_args()

    src, dst = Path(a.snapshot), Path(a.out)
    if dst.exists():
        shutil.rmtree(dst)
    # Regular files only: A snapshot also holds dangling symlinks (sysfs device links).
    for path in sorted(p for p in src.rglob("*") if p.is_file() and not p.is_symlink()):
        target = dst / path.relative_to(src)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)

    host = (dst / "proc/sys/kernel/hostname").read_text().strip()
    smbios = (dst / "sys/class/dmi/id/product_uuid").read_text().strip()
    cmdline = (dst / "proc/cmdline").read_text()
    root_uuids = re.findall(r"root=(?:PART)?UUID=([0-9a-fA-F-]{36})", cmdline)
    macs = [p.read_text().strip() for p in dst.glob("sys/class/net/*/address")]

    text_map = {host: a.host_name, smbios: FIXED_SMBIOS}
    text_map.update({u: FIXED_ROOT for u in root_uuids})
    text_map.update({g: FIXED_ESP for g in a.esp_guid})
    text_map.update({m: FIXED_MAC for m in macs})
    if a.machine_id:
        text_map[a.machine_id] = FIXED_MACHINE_ID
    bytes_map = {mixed_endian(g): mixed_endian(FIXED_ESP) for g in a.esp_guid}
    bytes_map.update({mixed_endian(smbios): mixed_endian(FIXED_SMBIOS)})

    allowed = set(text_map.values())
    # The variable namespace GUIDs are part of every efivarfs file name.
    allowed |= {p.name.split("-", 1)[1] for p in dst.glob("sys/firmware/efi/efivars/*")}
    for path in sorted(p for p in dst.rglob("*") if p.is_file()):
        data = path.read_bytes()
        is_text = b"\0" not in data
        if is_text:
            for old, new in text_map.items():
                data = data.replace(old.encode(), new.encode())
                data = data.replace(old.upper().encode(), new.encode())
        else:
            for old, new in bytes_map.items():
                data = data.replace(old, new)
        if "MokList" in path.name and a.drop_mok_lists_containing:
            data = drop_mok_lists(data, [n.encode() for n in a.drop_mok_lists_containing])
        if is_text:
            for m in UUID_RE.findall(data):
                if m.decode().lower() not in {x.lower() for x in allowed}:
                    print(f"unmapped UUID {m.decode()} in {path.relative_to(dst)}", file=sys.stderr)
                    return 1
        path.write_bytes(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
