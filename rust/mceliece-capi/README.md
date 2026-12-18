# mceliece-capi

A C ABI over `../classic-mceliece-multi` so the C++ engine can use the same
pure-Rust Classic McEliece code as the Rust engine (all ten parameter sets).
It replaced the liboqs submodule on 2026-12-18.

- Header: `include/pqc_mceliece.h` (four functions: `pqc_mceliece_sizes`, `_keypair`,
  `_encaps`, `_decaps`; parameter-set ids 0..9).
- Built by the top-level `CMakeLists.txt` with `cargo build --release --locked` into the
  CMake build tree, when `WITH_MCELIECE_RUST=ON` (the default; off for WebAssembly).
  Not a member of the `rust/` workspace; it has its own `Cargo.lock`, pinned to the
  versions of `rand`, `zeroize`, `sha3` and `libc` the workspace already locks.
- Randomness comes from a caller callback; the C++ engine passes OpenSSL's `RAND_bytes`
  (its DRBG). A failing callback returns `PQC_MCELIECE_ERR_RNG`; no all-zero random bytes
  are ever used.
- Every length is checked against the parameter set's sizes before any memory is touched;
  any error zeroises the output buffers. Panics never cross the boundary
  (`panic = "unwind"` plus `catch_unwind`).
- Tests: `tests/test_mceliece_capi.c` (ctest name `mceliece_capi`), the ten-set KAT
  `tests/test_classic_mceliece_kat.cpp` and the cross-engine round trip
  `tests/test_classic_mceliece_cross_engine.cpp`.

Licence: AGPL-3.0-only for this crate; `classic-mceliece-multi` is MIT (see its
`LICENSE.txt`).
