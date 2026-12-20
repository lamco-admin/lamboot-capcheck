#!/bin/sh
# Seeds the corpora from files in the repository. Safe to rerun.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root="$here/.."
for target in report config_and_quirk redact; do mkdir -p "$here/corpus/$target"; done

# A real report, made by auditing the bundled offline fixture.
if [ ! -f "$here/corpus/report/q35" ]; then
    cargo run -q --manifest-path "$root/Cargo.toml" -- --offline-bundle "$root/tests/fixtures/uefi-q35-typical" --format json \
        > "$here/corpus/report/q35" 2>/dev/null || true
fi
[ ! -s "$here/corpus/report/q35" ] && rm -f "$here/corpus/report/q35"

# Config as one byte plus the text, and every shipped quirk the same way.
printf '\000format = "json"\nredact = true\ntimeout_secs = 5\nthreads = 2\nplugin_dirs = ["/a", "/b"]\n' \
    > "$here/corpus/config_and_quirk/config"
for q in "$root"/quirks.d/*.toml; do
    { printf '\001'; cat "$q"; } > "$here/corpus/config_and_quirk/$(basename "$q" .toml)"
done

printf 'user@example.com 192.168.1.20 fe80::1 aa:bb:cc:dd:ee:ff /home/greg host.example\n' > "$here/corpus/redact/text"
printf '{"k":"user@example.com","n":[1,"10.0.0.1",{"mac":"aa:bb:cc:dd:ee:ff"}]}' > "$here/corpus/redact/json"
