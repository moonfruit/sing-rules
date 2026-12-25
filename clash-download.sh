#!/usr/bin/env bash
set -euo pipefail
BIN=$(dirname "$(realpath "${BASH_SOURCE[0]}")")

work=$(mktemp -d .clash-download.XXXXXXXX)
trap 'rm -rf "$work"' EXIT

while read -r name url || [[ -n $name ]]; do
    [[ -z $name || $name == \#* ]] && continue
    if [[ $name == */* || $name == .* || -z $url ]]; then
        echo "Invalid Clash list entry: $name" >&2
        exit 1
    fi
    output="${name%.list}.list"
    echo ">>> $output << $url"

    # 每个来源单独检查，避免后一个 URL 成功掩盖前一个失败。
    "$BIN/bin/download-rule-source.sh" "$url" "$work/raw"
    awk '{ sub(/#.*/, "") } /[^[:space:]]/ { print }' "$work/raw" >>"$work/$output"
done <"$1"

# 所有来源下载成功后再替换各列表。
for list in "$work"/*.list; do
    sort -u -o "$list" "$list"
    mv "$list" "./${list##*/}"
done
