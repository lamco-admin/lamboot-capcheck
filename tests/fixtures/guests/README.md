# Guest fixtures

Four `--offline-bundle` directories that `tests/guest_replay.rs` replays through the audit. They come from `lamboot-capcheck snapshot` runs (as root) on four lab guests on 2026-12-24. All four are QEMU guests: three boot OVMF (EDK II 4.2026.08-1) and one boots SeaBIOS.

| Directory | Guest | What it exercises | Size |
|---|---|---|---|
| `debian-secure-boot` | Debian forky, OVMF, TPM 2.0 | Secure Boot enabled and deployed, `BootCurrent` 0004, one shim (16.1) in three files, six BLS entries that match `/proc/cmdline` | 67 KB, 52 files |
| `fedora-setup-mode` | Fedora 45, OVMF | Secure Boot disabled with `SetupMode` 1 and no Platform Key, shim 16.1, `BOOT_IMAGE=` in the live command line | 41 KB, 43 files |
| `bios-boot` | Debian 13, SeaBIOS | BIOS boot: no `/sys/firmware/efi`, so the Secure Boot, shim, `BootCurrent` and PXE checks skip | 33 KB, 24 files |
| `fedora-two-shims` | Fedora 43, OVMF | Two distinct shims (x86_64 and ia32, both 15.8), and a drifting `/etc/kernel/cmdline` next to one matching BLS entry | 53 KB, 48 files |

No fixture is over 200 KB. The largest single file is the 31 KB ACPI `DSDT`, which `acpi.checksums` reads whole.

## What came from the snapshot and what was added

Everything under `proc/`, `sys/` and `etc/os-release` is the snapshot's own content, scrubbed as described below, minus the files the replay doesn't read (`manifest.json`, `proc/mounts`, `proc/partitions`, `proc/version`, and on the Debian guest `sys/class/tpm/tpm0/tpm_version_major`). A file was dropped only if removing it left the whole JSON report unchanged.

A snapshot doesn't capture the ESP, the BLS entries or `/etc/kernel/cmdline`, so the shim and command-line checks have nothing to read in a real bundle. The files below were rebuilt from what the live `audit` reported on the same guest, and they are not captured data.

- `boot/efi/EFI/**/*.efi`: Stand-ins for the shim binaries. Each is 217 bytes (222 for the ia32 copies): an `MZ` stamp, a `$Version: N $` marker with the version the live run found, and the SBAT text. They aren't PE images, so `storage-boot.esp-loader-pe` and `secure-boot.sbat-in-efi-binaries` warn on them by construction. The tests don't assert those two checks. On `fedora-two-shims` the ia32 copies differ from the x86_64 ones by a few bytes so they count as a second binary, as they did live.
- `boot/efi/loader/entries/*.conf`, `boot/loader/entries/*.conf` and `etc/kernel/cmdline`: The command lines the live run recorded, in `title`, `version`, `linux`, `initrd` and `options` lines. The kernel and initrd files don't exist in the bundle, so `boot-mode.bls-entries-parseable` warns. The live run recorded the sorted form of each source line, which is what the files hold.

The live runs also showed `tpm.presence`, `tpm.get-capability` and the ESP free-space and LVM checks. The replay can't repeat them, because a snapshot has no `/dev/tpm*` and no mounted ESP, so they skip.

## Binary files

Two kinds, kept to what a check reads:

- `sys/firmware/efi/efivars/*`: The 4-byte attributes followed by the variable. `SecureBoot` and `SetupMode` are one byte. `Boot####`, `BootCurrent` and `BootOrder` feed the boot-entry checks. `PK`, `KEK`, `db` and `dbx` feed the Secure Boot checks and hold the distribution and Microsoft certificates, which are public. `db` on `debian-secure-boot` and `fedora-two-shims` also holds the public LamBoot release signing certificate, which names the project and its public contact address. `MokListRT`, `MokListXRT`, `MokListTrustedRT` and `SbatLevelRT` feed the shim and MOK checks.
- `sys/firmware/acpi/tables/*`: The ACPI tables the snapshot copied (`APIC`, `DSDT`, `FACP`, `FACS`, `MCFG`, `SSDT`, and `TPM2` on the Debian guest). The header and checksum checks read them. They hold the QEMU OEM strings and no machine identifier.

## What was scrubbed

The repository is public, so every value that identifies a machine was replaced by a fixed value. The same value is used for the same original everywhere, so a check that compares two files still compares them.

| Original | Replacement |
|---|---|
| Hostname | `debian-guest`, `fedora-guest`, `bios-guest`, `fedora-lab-guest` |
| SMBIOS UUID (`product_uuid`) | `00000000-0000-4000-8000-000000000001` |
| Root file system UUID or PARTUUID in the command line | `00000000-0000-4000-8000-000000000002` |
| GPT partition GUID in the `Boot####` device paths (also in binary form) | `00000000-0000-4000-8000-000000000003` |
| Machine ID (Fedora command line and BLS names) | `00000000000000000000000000000001` |
| MAC address | `02:00:00:00:00:01` |

The placeholders are easy to tell from real data: every UUID starts with `00000000-0000-4000-8000-00000000000`, the machine ID is 31 zeros and a one, and the MAC is a locally administered address of zeros. The lab's own addresses never appeared in a snapshot. `product_serial` was empty.

One more change: The Debian guest's `MokListRT` also held a lab test certificate that named a lab VM. The signature list holding it was removed, so the list count is one lower than on the live guest (1 list and 1 certificate, the Debian Secure Boot CA).

The CPU model in `proc/cpuinfo` is the lab host's and stays, since the CPU checks read it.

## Making a new one

1. Run `lamboot-capcheck snapshot --bundle OUT` as root on the guest. Note the GPT partition GUID from `efibootmgr -v` and, on Fedora, the machine ID.
2. Run `python3 -I scrub-snapshot.py SNAPSHOT_DIR NEW_DIR HOST_NAME --esp-guid GUID [--machine-id HEX] [--drop-mok-lists-containing TEXT]` from this directory. It stops if a UUID is left that it has no replacement for.
3. Add the rebuilt ESP and command-line files if a test needs them, using the values the live `audit` reported.
4. Remove each file in turn and keep it only if the JSON report from `lamboot-capcheck --offline-bundle NEW_DIR --json audit` changes (apart from `generated_at`).
5. Search the result for the original hostname, UUIDs and MAC address, in text and in binary form, before committing.
