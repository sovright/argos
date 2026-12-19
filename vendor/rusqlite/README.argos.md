# SQLite security update for the NU8 wallet SDK

The pinned wallet SDK and schemerz-rusqlite 0.371.0 require rusqlite 0.37.
This path patch keeps the wrapper's API and Rust sources intact. It changes
the libsqlite3-sys requirement from 0.35.0 to exactly 0.39.1 in Cargo.toml
and Cargo.toml.orig. The unused nested Cargo.lock is omitted. The workspace
lockfile selects the native library for the application.

## Provenance

- [rusqlite 0.37.0 archive](https://static.crates.io/crates/rusqlite/rusqlite-0.37.0.crate)
  SHA-256 `165ca6e57b20e1351573e3729b958bc62f0e48025386970b6e4d29e7a7e71f3f`
  matches the registry checksum in the previous workspace lockfile.
- [libsqlite3-sys 0.39.1 archive](https://static.crates.io/crates/libsqlite3-sys/libsqlite3-sys-0.39.1.crate)
  SHA-256 `14a5f01b87b92705d07b433c06f96cbc764637d81a0bffb5734ce17cf0f9a2b3`.
  Its bundled sqlite3.c has SHA3-256
  `e2b869d3003b33c942b7dd7063604fbc53553e1b66609570df39b9b7b558ee81`,
  matching the [SQLite 3.54.1 release](https://sqlite.org/releaselog/3_54_1.html).
  This includes the [WAL page size fix](https://rustsec.org/advisories/RUSTSEC-2026-0459.html).

Run `python3 scripts/check-nu8-sdk.py` to verify the patched manifests,
all archived sources and the native lock entry offline. The script hashes
the upstream tree after reversing the two exact version changes. To reproduce
the baseline, verify the archive checksum and extract all files except the
nested lockfile. Sort the relative paths and hash each UTF-8 path, NUL byte
and binary SHA-256 file digest into one SHA-256 stream.

The linked library version is checked in the nu8_readiness test. Exercise
the legacy database migration and wallet reopen tests in nu7_readiness
whenever this binding changes. Retire the path patch once the wallet SDK
and migration dependencies support a patched native release directly.
