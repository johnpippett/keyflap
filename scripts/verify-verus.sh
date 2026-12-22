#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo"

update=0
while [[ $# -gt 0 ]]; do
  case $1 in
    --update) update=1; shift ;;
    -h|--help)
      echo "usage: scripts/verify-verus.sh [--update]"
      exit 0
      ;;
    *)
      echo "verify-verus: unknown option $1" >&2
      exit 1
      ;;
  esac
done

export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.local/opt/rustup}"
export CARGO_HOME="${CARGO_HOME:-$HOME/.local/opt/cargo}"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.100.1}"

if [[ -d "$CARGO_HOME/bin" ]]; then
  export PATH="$CARGO_HOME/bin:$PATH"
fi

verus_bin="${VERUS_BIN:-}"
if [[ -z "$verus_bin" ]]; then
  if command -v verus >/dev/null 2>&1; then
    verus_bin=$(command -v verus)
  else
    for candidate in \
      "$HOME/.local/opt/verus/verus-x86-linux/verus" \
      "$HOME/.local/opt/verus/verus-arm64-linux/verus" \
      "$HOME/.local/opt/verus/verus-arm64-macos/verus" \
      "$HOME/.local/opt/verus/verus-x86-macos/verus" \
      "$HOME/.local/opt/verus/verus"; do
      if [[ -x "$candidate" ]]; then
        verus_bin="$candidate"
        break
      fi
    done
  fi
fi

if [[ -z "$verus_bin" || ! -x "$verus_bin" ]]; then
  echo "verify-verus: verus binary not found (set VERUS_BIN or install under ~/.local/opt/verus)" >&2
  exit 1
fi

verus_dir=$(dirname "$verus_bin")
macro_lib=""
for ext in so dylib dll; do
  if [[ -f "$verus_dir/libverus_builtin_macros.$ext" ]]; then
    macro_lib="$verus_dir/libverus_builtin_macros.$ext"
    break
  fi
done

if [[ -z "$macro_lib" ]]; then
  echo "verify-verus: libverus_builtin_macros not found next to $verus_bin" >&2
  exit 1
fi

if ! command -v rustc >/dev/null 2>&1; then
  echo "verify-verus: rustc not found (install Rust $RUSTUP_TOOLCHAIN with wasm32-unknown-unknown)" >&2
  exit 1
fi

mapfile -t verified_files < <(find verification/verus/src -type f -name '*.rs' ! -path 'verification/verus/src/lib.rs' | LC_ALL=C sort)
if (( ${#verified_files[@]} == 0 )); then
  echo "verify-verus: no verified Rust modules found under verification/verus/src" >&2
  exit 1
fi

bypass_pattern='\b(assume|admit|external_body|external|external_fn_specification|external_type_specification|external_trait_specification|external_trait_extension|external_derive|assume_specification|exec_allows_no_decreases_clause|verus_keep_ghost)\b'

if grep -nE "$bypass_pattern|\bunsafe\b|#\[cfg\(" "${verified_files[@]}"; then
  echo "verify-verus: forbidden proof bypass, unsafe, or cfg attribute in verified module" >&2
  exit 1
fi

if grep -nE "$bypass_pattern" verification/verus/src/lib.rs; then
  echo "verify-verus: forbidden proof bypass in verification/verus/src/lib.rs" >&2
  exit 1
fi

echo "verify-verus: running Verus proofs..."
"$verus_bin" --crate-type=lib verification/verus/src/lib.rs

tmp_wasm=$(mktemp "${TMPDIR:-/tmp}/signer_core.XXXXXX.wasm")
trap 'rm -f "$tmp_wasm"' EXIT

echo "verify-verus: building wasm32-unknown-unknown module..."
rustc --edition=2021 --crate-name signer_core --crate-type=cdylib --target=wasm32-unknown-unknown \
  -C opt-level=2 -C lto=fat -C codegen-units=1 -C panic=abort -C debuginfo=0 -C strip=symbols \
  --remap-path-prefix="$repo=/src" \
  --extern "verus_builtin_macros=$macro_lib" \
  -o "$tmp_wasm" verification/verus/src/lib.rs

committed="packages/signer/src/verified/signer_core.wasm"
if [[ $update -eq 1 ]]; then
  mkdir -p "$(dirname "$committed")"
  cp "$tmp_wasm" "$committed"
  chmod 644 "$committed"
  echo "verify-verus: updated $committed ($(wc -c < "$committed") bytes)"
  exit 0
fi

if [[ ! -f "$committed" ]]; then
  echo "verify-verus: missing committed binary $committed" >&2
  exit 1
fi

if ! cmp -s "$tmp_wasm" "$committed"; then
  echo "verify-verus: drift detected between rebuilt WASM and $committed" >&2
  echo "verify-verus: run scripts/verify-verus.sh --update if source changes are intentional" >&2
  exit 1
fi

echo "verify-verus: ok (proofs verified, zero drift against $committed)"
