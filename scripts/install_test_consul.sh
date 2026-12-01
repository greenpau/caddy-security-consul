#!/usr/bin/env bash
# Install the verified Consul binary used by the local and CI E2E suites.
set -euo pipefail

if [[ $# -ne 0 ]]; then
    printf 'Usage: %s\n' "$0" >&2
    exit 2
fi

consul_version=1.22.7
# Hashes from https://releases.hashicorp.com/consul/1.22.7/consul_1.22.7_SHA256SUMS.
case "$(uname -s):$(uname -m)" in
    Linux:x86_64)
        consul_platform=linux_amd64
        consul_checksum=fe25cecd8dd3552a8e5b0941cde1d79bb6004eac384aa45679dd1398f947201d ;;
    Linux:aarch64|Linux:arm64)
        consul_platform=linux_arm64
        consul_checksum=db54c5fb7c5ceaef97a38ca45dcc0f649ff592a48c73ab320e2d535c78e136cc ;;
    Darwin:x86_64)
        consul_platform=darwin_amd64
        consul_checksum=4c768e809905e4ea1869a956e307d6311ebd592888f1dba2a2fbd72bcfe4f18e ;;
    Darwin:arm64)
        consul_platform=darwin_arm64
        consul_checksum=6356b66f92f81d20e13129b09cdbacae7179952b7285e22f8ef8f8dffbf49758 ;;
    *)
        printf 'Install Consul v%s for this platform and set CONSUL_TEST_BINARY to its path.\n' \
            "$consul_version" >&2
        exit 1 ;;
esac

consul_root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
consul_bin_dir="$consul_root/tmp/tools/consul"
consul_archive="consul_${consul_version}_${consul_platform}.zip"
mkdir -p -- "$consul_bin_dir"
consul_download=$(mktemp -d "$consul_bin_dir/.install.XXXXXXXX")
trap 'rm -rf -- "$consul_download"' EXIT
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --retry 3 --connect-timeout 15 --max-time 150 \
    --output "$consul_download/$consul_archive" \
    "https://releases.hashicorp.com/consul/$consul_version/$consul_archive"
(
    cd -- "$consul_download"
    printf '%s  %s\n' "$consul_checksum" "$consul_archive" | shasum -a 256 -c - >&2
)
unzip -p "$consul_download/$consul_archive" consul > "$consul_download/consul"
chmod 0755 "$consul_download/consul"
"$consul_download/consul" version >&2
mv -f -- "$consul_download/consul" "$consul_bin_dir/consul"
printf '%s\n' "$consul_bin_dir/consul"
