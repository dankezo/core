# crypto-diff

Differential cryptographic testing harness implementing the standardized-primitive
admission gate in `ARCHITECTURE.md` section 8(b) (#79).

It cross-checks independent implementations of the admitted hash primitives so a
silent divergence in any one of them fails CI instead of reaching the wire:

| Primitive | Oracle | Compared against |
|---|---|---|
| SHA3-256 | `libcrux-sha3` (formally verified) | RustCrypto `sha3` |
| SHAKE256 (32-byte output) | `libcrux-sha3` | RustCrypto `shake` |
| SHA-256 | `libcrux-sha2` | RustCrypto `sha2`, clean-room `pq_bench::sha256` |

## Pinned versions

Exact versions are pinned with `=` requirements in `Cargo.toml` and locked in the
workspace `Cargo.lock`:

- `libcrux-sha3 =0.0.13`
- `libcrux-sha2 =0.0.11`
- `sha3 =0.12.0`
- `sha2 =0.11.3`
- `shake =0.1.0` (RustCrypto split SHAKE out of the `sha3` crate in the 0.12
  series; SHAKE256 is required because `SLH-DSA-SHAKE-128s` depends on it)
- `pq-bench` (workspace path dependency, for the clean-room SHA-256)

All are `MIT`/`Apache-2.0` and pass Gate G0 (`cargo deny check licenses`) with no
`deny.toml` waivers.

## Feature-flag / reproducibility policy

- Default features only. The libcrux SIMD features (`simd128`, `simd256`) and
  `libcrux-sha2/expose-hacl` stay **disabled**, so the harness exercises the
  portable code paths and builds identically on any CI runner without
  target-specific flags. No C/ASM build steps are involved: both libcrux crates
  compile as pure Rust (`libcrux-hacl-rs` is the Rust port of HACL*).
- No lattice crates (`libcrux-ml-dsa`, `libcrux-ml-kem`) are imported; Layer 1
  stays strictly hash-based per `CONSTITUTION.md` section 2.1.
- `crates/core-types` and `crates/pq-bench` gain zero new dependencies; every
  external dependency lives in this crate only.

## What the tests cover

`tests/differential.rs` (run by Gate G3 in debug and release):

- NIST known-answer vectors (FIPS 180-4 / FIPS 202): empty, `abc`, the 56-byte
  NIST message, the 136-byte Keccak rate boundary, the 144-byte baseline header,
  the 176-byte MMR-header candidate (#72), and 1,000,000 x `a`, checked against
  every implementation.
- A deterministic differential corpus (fixed-seed xorshift64*, byte-identical on
  every run) over **every** input length `0..=4096` for SHA3-256, SHAKE256 and
  the three-way SHA-256 comparison.
- Streaming parity: chunked/incremental updates (chunk sizes 1, 3, 63, 64, 65,
  135, 136, 137, 1024) with empty updates interleaved, against one-shot digests.
- `reset()` / repeated `finalize()` cycles per implementation, including
  libcrux-sha2's non-consuming `finish`.
- Unaligned sub-slices at offsets 1..16 across boundary lengths.
