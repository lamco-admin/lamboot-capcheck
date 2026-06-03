# Roadmap

`lamboot-capcheck` is a vendor-neutral firmware/platform capability auditor: it
probes a host across many boot-relevant domains, cross-references a curated
quirks database, and emits human / markdown / JUnit-XML reports. It originated
inside `lamboot-tools` and was extracted to its own repository.

It is **not yet a finished 1.0**. This file records the direction.

## Near-term

- **Test hardening (priority).** Coverage is light relative to the code size.
  The hardware-probing domains are fixture-replayed; the pure logic (quirks
  matching, report building, output formatters, `verify/` checks, install-hint
  derivation, CLI parsing) should have direct unit tests. Grow the
  `tests/fixtures/` corpus with real machines across vendors.
- **Distribution / attribution.** Binary releases and distro packages must
  carry a `THIRD_PARTY_NOTICES.md` aggregating dependency license texts (MIT and
  Apache-2.0 both require it in binary distributions — a hard packaging
  requirement on most distros). Generated from the lockfile by `cargo-about`
  (`about.toml` + `about.hbs`) and refreshed in `publish/build-capcheck-binary.sh`.
  capcheck's own code needs no upstream attribution — it is original work, not a
  fork.
- **TPM 2.0 deep coverage** (`tpm` feature) via `tss-esapi`: TPM2_Quote / NV
  index work. Today the `tpm2` domain runs a narrow in-house client
  (GetCapability + PCR_Read).

## Direction

- Broaden domain coverage and the quirks DB beyond the current fleet.
- Stabilize the library API (the `domains`/`verify`/`report` surface) so other
  tools can embed capability probing.
- Keep the core strictly vendor-neutral; lamboot-specific logic stays behind the
  `lamboot-integration` feature.

## Quirks database — re-home as independent data

The quirks DB (`quirks.d/*.toml`) is **data, not code**, but it currently lives
inside this crate and is embedded at build time (`include_str!`). That couples
quirk updates to capcheck releases, blocks reuse by other lamboot tools, and
diverges from how comparable databases are distributed (RUSTSEC advisory-db,
udev `hwdb`, `pci.ids`, fwupd/LVFS). Long-term the quirks DB should be an
independently-versioned data source:

1. Extract to a standalone `lamboot-quirks` repo (TOMLs + schema + a loader).
2. capcheck loads it as **embedded fallback + optional system data dir**
   (e.g. `/usr/share/lamboot/quirks.d/`), so a new quirk is a data update, not a
   code release — and other tools can consume the same knowledge base.
3. Optionally, later, a fetched/cached metadata feed (LVFS-style) if scale
   warrants.

Until then it stays embedded here.

## Why it's worth it

crates.io has the building blocks (SMBIOS/DMI parsers, TPM2 libraries, UEFI-app
crates) but **no unified, vendor-neutral boot-capability auditor**. The closest
analogs (`chipsec`, `fwts`) live outside the Rust ecosystem and target firmware
*security* / ACPI *compliance* rather than boot-readiness with evidence bundles
and machine-readable output.
