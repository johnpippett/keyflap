# The pinned service-mode runtime (docs/ISOLATION_PLAN.md D4), sourced by install.sh and
# build-bundle.sh (Linux) and by packages/install/macos/install.sh, so the release build and
# the installers check the same values. Plain variables, not an associative array: macOS
# ships bash 3.2, which has none.
# Bump NODE_* together (sha256 from https://nodejs.org/dist/vX/SHASUMS256.txt), and
# CHROMIUM_REVISION together with Playwright (`pnpm check:pins` checks 1.66.1 / 1260);
# build-bundle.sh refuses a bundle whose Playwright expects another revision.
# The GUARD_* pins below must equal GUARD_MODEL_FILES and GUARD_MODEL_BASE_URL in
# packages/core/src/guard-contract.ts; `pnpm check:pins` checks that.
# shellcheck shell=bash disable=SC2034
NODE_VERSION=26.15.1
NODE_SHA256_linux_x64=382e7f8a496c242fcfa2063d23d7904cb5b0629a6cb059e26548f047511e41ae
NODE_SHA256_linux_arm64=47740c479c839dec174bfffccda8207540211c4d33031759fa168472f2fa6420
NODE_SHA256_darwin_arm64=6c0bb15defe2f5ce840456c1fbb47a9e53a5783ae6a6da0014b73bb81f0d2d20
CHROMIUM_REVISION=1260
# The Chrome for Testing build put inside Playwright's revision directories: 161.0.8219.4
# matches Playwright 1.66.1's Chromium 161.0.8219.4. Independent
# of CHROMIUM_REVISION, and it is the security patch level to bump.
CHROME_FOR_TESTING_VERSION=161.0.8219.4
CFT_SHA256_linux64_full=bab3d35844e4db61a3393fef2347fb6c8f41d2e8a5eaafb2aa87e4696684d859
CFT_SHA256_linux64_shell=5a72bbd73f9031eaca95a604d8e0c2a88286bf35109f2036928ca28c0152a430
CFT_SHA256_linux_arm64_full=bf01cb7c4e50570e919d53017cd5f546c65879fe7c68ff84698ef836b2944174
CFT_SHA256_linux_arm64_shell=92677b97e77ff53aea4b4711b03521179adb880d199b90ba0b838e17273ec5e9
CFT_SHA256_mac_arm64_full=8a19ebf4f00a0c1a45565d5bdba8d256dcdca26c1abc467515b01e0ad95a85bf
CFT_SHA256_mac_arm64_shell=e83e1a940a6cda44cdc72a07c85da0452997723018761cf560de28cb7d3535c7
CFT_SHA256_mac_x64_full=4409170ff479014c6404d35de9bb9cee90406d3b3454dfadb5a367981fc27c5b
CFT_SHA256_mac_x64_shell=92462e2436870bcefffb92ddcfc02d3f6132cd121761d48aa97819ba984b321a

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
