# Remediation notes

Pages that the remediation links in a report point to.

## acpi-checksums

Every ACPI table carries a checksum byte chosen so that all bytes of the table sum to zero modulo 256. The `acpi.checksums` check reads each table from `/sys/firmware/acpi/tables` and reports the ones that don't.

A real mismatch is a firmware bug, or a table the kernel exposed only in part. No command on the host fixes it. To investigate, dump the tables with `acpidump`, decompile them with `iasl -d`, and look at the table named in the report. A BIOS or UEFI update from the vendor is the usual fix.

### acpi-checksums-facs

The ACPI specification gives the FACS (Firmware ACPI Control Structure) no checksum field, and the kernel exposes a runtime copy of it that firmware and the OS both write to. A mismatch reported for `FACS` is benign on most kernels and needs no action.

## microcode-age

The `cpu-platform.microcode-age` check compares the loaded CPU microcode revision with the newest revision capcheck knows for that CPU. An old revision can leave known CPU errata unpatched, some of which affect boot.

Update the microcode package from your distribution (for example `intel-microcode` or `amd64-microcode` on Debian and Ubuntu, `microcode_ctl` on Fedora and RHEL), regenerate the initramfs if your distribution asks for it, and reboot so the new microcode loads early.

## sbat-in-efi-binaries

SBAT (Secure Boot Advanced Targeting) is a section in signed EFI binaries such as shim and GRUB. Firmware and shim use it to refuse binaries whose generation number has been revoked. The `secure-boot.sbat-in-efi-binaries` check looks for that section in the binaries on the ESP and reports the ones without it.

Update shim from your distribution's signed package, which carries current SBAT data, and let the package refresh the copy on the ESP. Do not copy binaries between machines by hand.

## lvm-thin-migration

LamBoot v1 cannot read a root or `/boot` volume that lives on an LVM thin pool. Move `/boot` onto a regular (non-thin) logical volume, or onto its own partition:

1. Create a regular logical volume in a volume group that is not thin-provisioned, or a partition.
2. Copy the contents of `/boot` onto it, and point `/etc/fstab` at the new volume.
3. Reinstall the boot loader and regenerate its configuration (`grub-install` and `update-grub` on Debian and Ubuntu).

Keep a backup of `/boot` first. The `lvm-thin-pool-not-supported-v1` entry in [quirks.md](quirks.md) describes the same problem.
