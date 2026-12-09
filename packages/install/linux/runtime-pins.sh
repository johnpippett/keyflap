# The pinned service-mode runtime (docs/ISOLATION_PLAN.md D4), sourced by install.sh and
# build-bundle.sh (Linux) and by packages/install/macos/install.sh, so the release build and
# the installers check the same values. Plain variables, not an associative array: macOS
# ships bash 3.2, which has none.
# Bump NODE_* together (sha256 from https://nodejs.org/dist/vX/SHASUMS256.txt), and
# CHROMIUM_REVISION together with Playwright (`pnpm check:pins` checks 1.65.1 / 1255);
# build-bundle.sh refuses a bundle whose Playwright expects another revision.
# The GUARD_* pins below must equal GUARD_MODEL_FILES and GUARD_MODEL_BASE_URL in
# packages/core/src/guard-contract.ts; `pnpm check:pins` checks that.
# shellcheck shell=bash disable=SC2034
NODE_VERSION=26.14.0
NODE_SHA256_linux_x64=9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1
NODE_SHA256_linux_arm64=99064162db575e6a4cf77a6c34ea278b41d535808078766ec6ebd833915e872b
NODE_SHA256_darwin_arm64=57b68150e469154b550b3c7cc37311c53daeeb8517641d601e40c53e4c8ce26a
CHROMIUM_REVISION=1255
# The Chrome for Testing build put inside Playwright's revision directories: 159.0.8154.33
# updates the 159.0.8154 branch ahead of Playwright 1.65.1's bundled 159.0.8154.6. Independent
# of CHROMIUM_REVISION, and it is the security patch level to bump.
CHROME_FOR_TESTING_VERSION=159.0.8154.33
CFT_SHA256_linux64_full=892ea184f6738de789b1e3fc18f66ac8d7a1f55b473f688cb27fe0b1b55f409e
CFT_SHA256_linux64_shell=50664258def7bad1793d527b30c900540b668462686e3cc5862e65036652a190
CFT_SHA256_linux_arm64_full=84e7ec54c9e3d7d03435fda89a2e71cef7e5117b2abd5e2fafa8d7f3521963b7
CFT_SHA256_linux_arm64_shell=6f08e46a33caa8940b6ac77c082d187b6e4cbf099997eea28dbed75dd1050432
CFT_SHA256_mac_arm64_full=00b33fd0c8dc9b5ef33301763df177a566424cce328be303c1736581c4a09ffe
CFT_SHA256_mac_arm64_shell=f3e5fa5eb5c4803024fd3e198175cddd6cbd40dfd9e2aef75c2d3bf924010457
CFT_SHA256_mac_x64_full=e8f2f419e9dbff7599def39acedffd5ef6897891c834f874c28fe436344f43f3
CFT_SHA256_mac_x64_shell=d251b6d9e535c6cf5413ec948e1ef55156f4473956f9f452ff4cad3ba1474c97

# node_sha256 OS ARCH: the pinned SHA-256 of node-vNODE_VERSION-OS-ARCH.tar.xz, or nothing.
node_sha256() {
  eval "printf '%s' \"\${NODE_SHA256_$1_$2:-}\""
}

# cft_sha256 PLATFORM KIND: the pinned SHA-256 of the Chrome for Testing archive, or nothing.
cft_sha256() {
  local key
  key=$(printf '%s_%s' "$1" "$2" | tr '-' '_')
  eval "printf '%s' \"\${CFT_SHA256_$key:-}\""
}

# The intent guard model (KEYF-33), baked into every bundle as bundle/guard/ and copied to
# /opt/keyflap/guard by the installers. build-bundle.sh fetches it from the guard-model-v1
# GitHub release and checks it against these pins; the installers check it again.
GUARD_MODEL_BASE_URL=https://github.com/johnpippett/keyflap/releases/download/guard-model-v1
GUARD_MODEL_FILES='guard-int8.onnx tokenizer.json guard-config.json'
GUARD_SHA256_guard_int8_onnx=e3880d9679edc4f271339829ab4d095c9b42b0a0fc72f88f9fa7990a6bc1ba84
GUARD_BYTES_guard_int8_onnx=17265947
GUARD_SHA256_tokenizer_json=e0a696f1fbf0f2c7d212e8b9e133250d19bd1c7e5bc34fc91c59d008894dc7b1
GUARD_BYTES_tokenizer_json=3583326
GUARD_SHA256_guard_config_json=885f3e184af3a2d25cf4216d28f3519fb2ecbd83dab62e5e6b74b94860590e0f
GUARD_BYTES_guard_config_json=1759

# guard_pin sha256|bytes FILE: the pinned value for one model file, or nothing.
guard_pin() {
  local key
  key=$(printf '%s' "$2" | tr '.-' '__')
  case $1 in
    sha256) eval "printf '%s' \"\${GUARD_SHA256_$key:-}\"" ;;
    bytes) eval "printf '%s' \"\${GUARD_BYTES_$key:-}\"" ;;
  esac
}

# guard_file_problem DIR FILE: nothing and status 0 when DIR/FILE is a regular non-symlink file
# of the pinned size and SHA-256; otherwise the problem on stdout and status 1. The sourcing
# script defines guard_sha256_of FILE (the hex digest alone), like cft_hash_check, because the
# hash command differs by OS. Fail closed: an unreadable file or an undefined helper is a problem.
guard_file_problem() {
  local dir=$1 f=$2 size sum
  if [[ ! -f $dir/$f || -L $dir/$f ]]; then echo "$f is missing or not a regular file in $dir"; return 1; fi
  size=$(wc -c <"$dir/$f" | tr -d ' ')
  if [[ $size != "$(guard_pin bytes "$f")" ]]; then echo "$f is $size bytes, expected $(guard_pin bytes "$f")"; return 1; fi
  sum=$(guard_sha256_of "$dir/$f" 2>/dev/null) || sum=
  if [[ -z $sum || $sum != "$(guard_pin sha256 "$f")" ]]; then echo "$f does not match its pinned SHA-256"; return 1; fi
}

# guard_dir_problem DIR: the first problem with the three model files in DIR, as above.
guard_dir_problem() {
  local f
  for f in $GUARD_MODEL_FILES; do guard_file_problem "$1" "$f" || return 1; done
}
