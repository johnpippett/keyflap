# The pinned service-mode runtime (docs/ISOLATION_PLAN.md D4), sourced by install.sh and
# build-bundle.sh (Linux) and by packages/install/macos/install.sh, so the release build and
# the installers check the same values. Plain variables, not an associative array: macOS
# ships bash 3.2, which has none.
# Bump NODE_* together (sha256 from https://nodejs.org/dist/vX/SHASUMS256.txt), and
# CHROMIUM_REVISION together with Playwright (`pnpm check:pins` checks 1.66.0 / 1259);
# build-bundle.sh refuses a bundle whose Playwright expects another revision.
# The GUARD_* pins below must equal GUARD_MODEL_FILES and GUARD_MODEL_BASE_URL in
# packages/core/src/guard-contract.ts; `pnpm check:pins` checks that.
# shellcheck shell=bash disable=SC2034
NODE_VERSION=26.15.0
NODE_SHA256_linux_x64=8cca2e7a67e8e7d21ba7929638b18c5ad1c77a3229c1105b687dd1522b7c3fc6
NODE_SHA256_linux_arm64=9e5b85bcf94d014fa1790a3215f9d72974ad5832fa9f9b9459fa01d415fd30af
NODE_SHA256_darwin_arm64=301ba5407ac685098145d542eebcba79937595064d4b65a57a94321821c2cf1f
CHROMIUM_REVISION=1259
# The Chrome for Testing build put inside Playwright's revision directories: 160.0.8195.19
# matches Playwright 1.66.0's bundled milestone 160 build. Independent of CHROMIUM_REVISION,
# and it is the security patch level to bump.
CHROME_FOR_TESTING_VERSION=160.0.8195.19
CFT_SHA256_linux64_full=ba295919382ff9695960754ef033405f1143183b7e2801aeafa73371850e7e88
CFT_SHA256_linux64_shell=0809928b7d89fff5fbb0f135afd93b950be8d4260631eda83f9ab7bda23e5e2b
CFT_SHA256_linux_arm64_full=ec3473850f295bdb38f8452a9e98d2e0ec270f2344791545d8e3ad9228248b30
CFT_SHA256_linux_arm64_shell=ed459b696ed0f854e19facbd7f231b2282f1d707fe0c48d153e8ba4e872c846b
CFT_SHA256_mac_arm64_full=37691c711e0ed456563003c0cb073508ad9785b5f79b2485c0a83c0df98e0a0b
CFT_SHA256_mac_arm64_shell=b3d3f679305164de15141ae6d47ee77684aeaf27df18385e0e511601e38ca3da
CFT_SHA256_mac_x64_full=fe349285c12648019c698b4efb2241caee1cf2d4997704eb14bbcb6b56836310
CFT_SHA256_mac_x64_shell=629f2a6151218b408261348f195c113d604ef6483b8f0d687b725c8f998b14fb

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
