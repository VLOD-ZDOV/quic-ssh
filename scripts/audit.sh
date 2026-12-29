#!/bin/sh
# Run from the repository root. Preserve normal cargo-audit behavior for
# other versions and builds without the verified workaround.
set -eu
versions=$(awk '/^name = "curve25519-dalek"$/ { getline; gsub(/"/, "", $3); print $3 }' Cargo.lock)
vulnerable=
all_serial=yes
for v in $versions; do
    case $v in
        5.[1-9]* | 5.[0-9][0-9]*) ;;
        4.1.*)
            vulnerable=yes
            # https://rustsec.org/advisories/RUSTSEC-2026-0620.html
            # Inspect the compiled dependency, since RUSTFLAGS can replace Cargo config.
            cfg=$(cargo rustc --locked --lib -p "curve25519-dalek@$v" -- --print cfg)
            backend=$(printf '%s\n' "$cfg" | grep '^curve25519_dalek_backend=' || true)
            if [ "$backend" != 'curve25519_dalek_backend="serial"' ]; then
                all_serial=no
            fi
            ;;
        *)
            all_serial=no
            ;;
    esac
done
if [ -n "$vulnerable" ] && [ "$all_serial" = yes ]; then
    echo 'RUSTSEC-2026-0620: verified curve25519-dalek 4.1.x serial backend'
    set -- "$@" --ignore RUSTSEC-2026-0620
fi
exec cargo audit "$@"
