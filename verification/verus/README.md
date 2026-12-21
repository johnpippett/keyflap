# Verified Signer Core

This directory holds the formally verified core for `packages/signer`.
Verus proves the Rust source files in `src/`.
The Rust compiler then builds those same files into the WebAssembly (WASM) module at `packages/signer/src/verified/signer_core.wasm`.
Node loads that module with built-in `WebAssembly` APIs and zero npm dependencies.

## Scope

The crate uses `#![no_std]` and has no external crates.
It contains two verified modules and one small Foreign Function Interface (FFI) boundary:

- `src/totp.rs`: proves RFC 4648 Base32 normalization, decoding, and encoding.
  It also proves RFC 4226 and RFC 6238 dynamic truncation, zero-padded decimal formatting, Time-Based One-Time Password (TOTP) counter division, and parameter bounds.
  Proved properties include round-trip encode-decode equivalence, no panics, no integer overflow, no out-of-bounds memory access, and fail-closed rejection of invalid input.
  Hash-Based Message Authentication Code (HMAC) computation stays in `node:crypto`.
- `src/policy.rs`: proves signer authorization checks for Section 5 security invariants.
  It proves strong-approval requirements, allow-for grant creation limits, allow-for grant use checks, and DNS label-boundary high-risk host matching.
  All timestamp comparisons use 128-bit signed arithmetic to prevent overflow.
- `src/lib.rs`: exposes fixed-size static buffers and `extern "C"` wrappers for the WASM boundary.
  Each wrapper checks buffer lengths before calling the verified functions.

## Trusted Computing Base

Verification relies on the following components:

- Verus and its bundled Z3 solver.
- The Rust compiler targeting `wasm32-unknown-unknown`.
- The thin WASM memory-slice wrappers in `src/lib.rs`.
- The TypeScript loader in `packages/signer/src/verified.ts`.
- Node's `WebAssembly` runtime and `node:crypto` HMAC implementation.

Verified modules (`src/totp.rs` and `src/policy.rs`) contain no `unsafe`, `assume`, `admit`, or `external_body` declarations.

## Verify and Rebuild

Install Verus `0.2026.12.13.c2ee748` and Rust `1.100.1` with the `wasm32-unknown-unknown` target.
Then run the verification and drift check from the repository root:

```bash
pnpm verify:verus
```

The script performs four checks:

1. Rejects any proof bypass (`assume`, `admit`, `external_body`, or `unsafe`) in verified modules.
2. Runs `verus` on `verification/verus/src/lib.rs`.
3. Compiles `verification/verus/src/lib.rs` to a temporary `.wasm` file with deterministic flags.
4. Compares the temporary `.wasm` file byte-for-byte with `packages/signer/src/verified/signer_core.wasm`.

To update the committed `.wasm` binary after you change verified Rust code, run:

```bash
scripts/verify-verus.sh --update
```
