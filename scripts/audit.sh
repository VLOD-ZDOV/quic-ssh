#!/bin/sh
# Run from the repository root. Preserve normal cargo-audit behavior for
# other versions, multiple versions and builds without the verified workaround.
set -eu
versions=$(awk '/^name = "curve25519-dalek"$/ { getline; print $3 }' Cargo.lock)
if [ "$versions" = '"4.1.3"' ]; then
    # https://rustsec.org/advisories/RUSTSEC-2026-0620.html
    # Inspect the compiled dependency, since RUSTFLAGS can replace Cargo config.
    cfg=$(cargo rustc --locked --lib -p curve25519-dalek -- --print cfg)
    backend=$(printf '%s\n' "$cfg" | grep '^curve25519_dalek_backend=' || true)
    if [ "$backend" = 'curve25519_dalek_backend="serial"' ]; then
        echo 'RUSTSEC-2026-0620: verified curve25519-dalek 4.1.3 serial backend'
        set -- "$@" --ignore RUSTSEC-2026-0620
    fi
fi
exec cargo audit "$@"
