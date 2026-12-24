# Quirks

Each section describes one entry of the compiled-in quirks database (`quirks.d/`). A report links to the section of the quirk it matched.

## ami-2024-secure-boot-cleared

**AMI Aptio V 2024-era SecureBoot clear on firmware update**  
Severity: major

Firmware update silently clears db/dbx in the affected AMI revisions.

AMI Aptio V revisions 5.27 through 5.34 (released between 2024-01 and
2024-09) silently clear the Secure Boot signature database (db/dbx) and
PK when applying a UEFI firmware update via the in-OEM updater. Affected
boards include various Gigabyte, ASUS, ASRock, and MSI consumer SKUs.
Observed downstream: shim refuses to boot with "MokSBState not in the
correct state" because PK got reset to Setup Mode while db is empty.

**Workaround.** Re-enroll PK/KEK from BIOS Setup → Boot → Secure Boot → Reset to Defaults; then reboot.

**Manual mitigation.** Boot into firmware setup, navigate to Secure Boot menu, choose 'Restore Factory Keys' or 'Reset to Defaults'.

**Permanent fix.** Updated AMI Aptio V 5.35+ no longer clears db on update.

**Source.** AMI BUG-2024-SBKEYS / Gigabyte Z790 forum threads 2024-08

## asus-g10aj-conout-fat-coupling

**ASUS G10AJ post-selection ConOut/FAT coupling**  
Severity: major

Post-selection trust_log emissions hang the firmware FAT driver on this hardware.

Observed on ASUS G10AJ (Lamco testing, 2026-05-26) and
reproducibly confirmed via force-off override (2026-05-27). With the quirk
forcibly disabled, pre-selection trust_log.record log::info! emissions
succeed (10+ events, dual-emitted to ConOut + flushed to spec path). The
FIRST post-selection trust_log.record(entry_selected) hangs the next FAT
op. Exact mechanism unknown.

**Workaround.** lamboot-core auto-detects this firmware via SMBIOS and applies a quirk: TrustLog::record is push-only (no log:: macro emission), trust.log path is /EFI/LamBoot/reports/trust.log, info!('Booting:') replaced with audit-log write, 5 post-selection trust_log.flush calls are skipped.

**Manual mitigation.** If running without LamBoot's quirk: avoid bootloaders that log to ESP between entry selection and kernel handoff.

**Permanent fix.** Unknown; vendor firmware bug. Reported to ASUS support 2026-05-26.

**Source.** Lamco test report, firmware audit (2026-05-26)

## debian-bug-1013320-thinkpad-x280-rsa4096-mok-freeze

**ThinkPad X280: shim 15.4-7 freezes loading grubx64.efi with RSA-4096 MOK**  
Severity: major

shim 15.4-7 freezes when loading grubx64.efi after importing an RSA-4096 cert into MokList on Lenovo ThinkPad X280.

Debian Bug #1013320 (June 2022) documents that shim 15.4-7 freezes when
loading grubx64.efi after importing an RSA 4096 certificate into MOKList.
Reporter reproduced on Lenovo ThinkPad X280 Debian bookworm/sid Linux 5.18.
Interestingly, loading fwupdx64.efi succeeded on the same machine with the
same RSA 4096 MOK key - suggesting the bug is specific to how shim verifies
the chained grubx64.efi loader, not all verification paths. No fix landed
before shim 15.8 (Sept 2023). For LamBoot use case with Config 3 (shim+MOK)
as a release path, the db signing certificate MUST be RSA 2048 - using RSA
4096 would freeze shim on MOK-enrolled X280 systems during every boot.

**Workaround.** Use RSA-2048 (not RSA-4096) for the db / KEK signing keys when building binaries to be loaded via shim+MOK chain.

**Manual mitigation.** If RSA-4096 keys are already enrolled, mokutil --delete to remove them and re-enroll with RSA-2048 keys.

**Permanent fix.** shim upstream fix landed in 16.x series (verify via release notes for specific shim release).

**Source.** https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1013320

## efidisk0-zfs-1m-size

**Proxmox efidisk0=1M too small for shim+grub+sbat**  
Severity: minor

Default 1MiB efidisk0 fills up rapidly with shim+grub+sbat updates - grow to 4M+ at create time.

Proxmox VMs default to a 1 MiB efidisk0 size when `pvesm` creates the
disk. This was sized for plain UEFI firmware variables only; modern
distros with shim, GRUB, sbat, and (potentially) multiple kernel
unified-image entries quickly exceed it. The result is silent failure
of `efibootmgr -c` and "no space left on device" from grub-install.

This isn't strictly a quirk of the underlying firmware - it's a
sizing decision in Proxmox's qemu-system-x86 cloud-init layer. capcheck
surfaces it because it manifests as a Secure Boot installation failure
indistinguishable from a real firmware bug.

**Workaround.** When creating the VM, set efidisk0 size to 4M or 8M: `qm set <vmid> -efidisk0 zfs-pool:1,efitype=4m,pre-enrolled-keys=1,size=4M`

**Manual mitigation.** Existing VM: detach efidisk0, grow underlying zvol, reattach.

**Permanent fix.** Proxmox 8.4+ defaults to 4M efidisk0.

**Source.** https://bugzilla.proxmox.com/show_bug.cgi?id=4892

## lenovo-ideapad-300-emergency-shutdown

**Lenovo IdeaPad 300/300S emergency-shutdown on UEFI variable delete**  
Severity: critical

Deleting any UEFI variable triggers a thermal-protection shutdown on these IdeaPad SKUs (firmware EC bug).

Lenovo IdeaPad 300-15IBR (80M3), 300-14ISK (80Q6), 300S-11IBR (80KU)
and several 80R-prefixed siblings (firmware ECP04WW through ECP06WW)
trigger an immediate emergency shutdown when a UEFI variable is
deleted via SetVariable(DataSize=0). The EC misinterprets the resulting
SMI as a critical thermal event. This breaks any tool that cleans up
stale UEFI variables - including some efivarfs-rm operations and the
nvram-round-trip probe.

This is the well-known 2016 "removing variables bricks the firmware"
class of bug; on this hardware family the failure mode is a power-off
rather than a full brick.

**Workaround.** Do NOT run `efibootmgr -b -B`, `efi-updatevar -d`, or capcheck `--invasive` on this hardware. lamboot-capcheck blocks the nvram-round-trip probe automatically when this quirk matches.

**Manual mitigation.** If you must clean up stale Boot#### entries, flash a Lenovo firmware update first (ECP07WW+ resolved the EC SMI handling).

**Permanent fix.** Lenovo BIOS ECP07WW (2017-04) and later.

**Source.** kernel.org/Bugzilla #198495 / Lenovo Forum 'IdeaPad 80M3 shutdown'

## lvm-thin-pool-not-supported-v1

**LamBoot v1 cannot read LVM thin-provisioned volumes**  
Severity: major

LamBoot v1.x can read flat LVM LVs but not thin pool LVs - the kernel + initrd must be on a regular LV.

The LamBoot v1 fs_backend_lvm.rs implementation parses LVM metadata
sufficient to find linear LVs and their PE-mapping but does NOT yet
handle thin pool LVs (lvol_pool_t metadata, btree data layout).
Distros that default to thinly-provisioned root (Fedora kickstart
with default `--grow --thin`) need to either:
  (a) install kernels on a non-thin /boot LV (the recommended layout), or
  (b) wait for LamBoot v2 thin pool support (no timeline).

This affects the LamBoot loader specifically - GRUB and shim work
because they're not parsing the LVM metadata directly.

**Workaround.** Use a separate non-thin /boot LV (the default on most modern installers).

**Manual mitigation.** Move /boot off the thin pool: pvmove + lvchange + grub-install. See https://github.com/lamco-admin/lamboot-capcheck/blob/main/docs/remediation.md#lvm-thin-migration.

**Permanent fix.** LamBoot v2 thin-pool support (no timeline).

**Source.** LamBoot design notes for its LVM reader (https://github.com/lamco-admin/lamboot)

## proxmox-pve-zfs-on-root-pbt

**Proxmox PVE zfs-on-root requires proxmox-boot-tool for kernel updates**  
Severity: minor

ESP must be synced via `proxmox-boot-tool refresh` after kernel package updates; UEFI boot will silently use stale kernel otherwise.

On Proxmox VE installs that use ZFS as the root filesystem, the ESP
holds copies of the kernel + initrd because GRUB cannot read ZFS at
UEFI runtime. The proxmox-boot-tool package manages this - it's
invoked from apt hooks during normal `apt upgrade pve-kernel-*`. When
the apt hook is missed (e.g. manual `dpkg -i pve-kernel-*.deb`, or
across a rescue boot), the ESP keeps the old kernel.

lamboot-capcheck flags this for visibility but does NOT itself sync
the ESP - that's proxmox-boot-tool's job.

**Workaround.** Run `proxmox-boot-tool refresh` after any manual kernel package install.

**Manual mitigation.** Verify with `proxmox-boot-tool status` that all configured ESPs have the latest pve-kernel.

**Permanent fix.** N/A - this is the architecture, not a bug.

**Source.** Proxmox docs: https://pve.proxmox.com/wiki/Host_Bootloader

## qemu-i440fx-pcie-incompatible

**QEMU i440FX: legacy chipset, lacks PCIe topology**  
Severity: low

i440FX + OVMF works but lacks PCIe; q35 is the recommended pairing for modern Linux UEFI VMs.

Proxmox / QEMU treats firmware (BIOS vs OVMF) and chipset (i440fx vs q35)
as independent choices. OVMF + i440fx works correctly but i440fx is a
1996-era chipset model lacking PCIe root complexes. For modern Linux VMs
on UEFI, q35 is the conventional choice and is required for PCIe
passthrough use cases. Migrating an existing i440fx VM to q35 may rename
network interfaces (ens18 → enp1s0 typically) due to PCIe topology
change; storage and root UUID are preserved.

This was observed during an EndeavourOS BIOS→UEFI migration
(2026-05-27): the VM was created on i440fx + SeaBIOS, switched to
ovmf + q35 in the same operation, and rebooted cleanly with network
interface name unchanged in this specific case.

**Workaround.** Either leave on i440fx (working) or switch to q35 with --machine q35 at qm set time.

**Manual mitigation.** Switch to q35; verify interface name persistence.

**Permanent fix.** n/a - both chipsets are supported.

**Source.** Lamco test report, i440fx to q35 migration of a QEMU guest (2026-05-27)

## qemu-q35-shpchp-error-16-benign

**QEMU q35: dmesg shpchp pci_hp_register error -16 (benign)**  
Severity: low

Linux's shpchp driver fails to register PCIe hotplug slots on QEMU q35; cosmetic only.

The kernel module shpchp (Standard Hot-Plug PCI Controller Protocol) prints
'pci_hp_register failed with error -16' (-EBUSY) for several PCIe slots on
QEMU q35 VMs. The errors come from Linux's PCIe hotplug controller failing
to register slot management for QEMU's emulated SHPC controller.

This is a known interaction between Linux's shpchp driver expectations and
QEMU's q35 chipset emulation. It does not affect boot, runtime, or any
LamBoot operation. Every q35 VM in a typical fleet will produce these
lines in early boot.

**Workaround.** Ignore. Cosmetic dmesg noise.

**Manual mitigation.** If desired: blacklist shpchp via /etc/modprobe.d/blacklist-shpchp.conf - but this disables a feature that has no functional effect on q35 either way.

**Permanent fix.** Linux kernel or QEMU upstream resolution; not blocking for v1.0.

**Source.** Multiple reports; e.g. https://bugzilla.redhat.com/show_bug.cgi?id=1834935

## shim-15-4-7-rsa4096-known-issue

**shim 15.4 through 15.7 cannot validate RSA-4096 MOKs**  
Severity: major

Distributing-vendor shims pre-15.8 throw 'MokListRT verification failed' for RSA-4096 keys; downgrade to RSA-2048 or upgrade shim.

The shim verification path in versions 15.4, 15.5, 15.6, and 15.7
contains a bug in the OpenSSL RSA verification stub where keys larger
than 3072 bits are silently truncated to fit a static buffer. This causes
RSA-4096 MOK enrollment to appear successful but every kernel signed
with that MOK then fails verification at the next boot.

This is the well-documented Debian Bug #1013320 / Ubuntu Bug #1986373
that affected several enterprise distros from 2022 through early 2024.
shim 15.8 (released 2024-02) fixed the buffer sizing.

**Workaround.** Generate RSA-2048 MOK keys instead of RSA-4096 until shim 15.8+ is installed.

**Manual mitigation.** Upgrade shim-signed to >= 15.8 (Debian bookworm-backports, Ubuntu 24.04 LTS+, Fedora 39+).

**Permanent fix.** shim 15.8 (https://github.com/rhboot/shim/releases/tag/15.8)

**Source.** https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=1013320
