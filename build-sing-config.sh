#!/usr/bin/env bash
set -euo pipefail
BIN=$(dirname "$(realpath "${BASH_SOURCE[0]}")")

if [[ -z $1 ]]; then
    echo "Usage: $0 <token>" >&2
    exit 1
fi
TOKEN="$1"

cd "$BIN"
./clash-to-sing.py -c config/config.json -rw -s preflight/saved-countries.json -t "$TOKEN" |
    sing-box format -c /dev/stdin |
    ./fix-format.py >private/config.json

TEMP=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sing-config.XXXXXXXX")
trap 'rm -rf "$TEMP"' EXIT

mkdir -p "$TEMP/apple"
cp config/apple/*.json "$TEMP/apple/"
sops decrypt config/apple/api.json >"$TEMP/apple/api.json"
sed -i'' "s|\$TOKEN|$TOKEN|g" "$TEMP/apple"/*.json
cp private/config.json "$TEMP/apple/zoo.json"
sing-box merge -C "$TEMP/apple" "$TEMP/merged.tmp"
./copy-config.py <"$TEMP/merged.tmp" >"$TEMP/base.json"

shopt -s nullglob
iphone_files=(config/iphone/*.json)
if (( ${#iphone_files[@]} > 0 )); then
    mkdir -p "$TEMP/iphone"
    cp "${iphone_files[@]}" "$TEMP/iphone/"
    sed -i'' "s|\$TOKEN|$TOKEN|g" "$TEMP/iphone"/*.json
    cp "$TEMP/base.json" "$TEMP/iphone/zzz-base.json"
    sing-box merge -C "$TEMP/iphone" private/config-iphone.json
else
    cp "$TEMP/base.json" private/config-iphone.json
fi

./prune-config.py <"$TEMP/base.json" >private/config-appletv.json
