#!/usr/bin/env bash
set -euo pipefail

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

    # 逐个下载到文件，避免多个 URL 只返回最后一次的状态，重试时也能丢弃残缺内容。
    curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 --max-time 60 -o "$work/raw" -- "$url"
    awk '{ sub(/#.*/, "") } /[^[:space:]]/ { print }' "$work/raw" >"$work/part"
    if [[ ! -s $work/part ]]; then
        echo "No Clash rules in $url ($output)" >&2
        exit 1
    fi
    cat "$work/part" >>"$work/$output"
done <"$1"

# 所有来源下载成功后再替换各列表。
for list in "$work"/*.list; do
    sort -u -o "$list" "$list"
    mv "$list" "./${list##*/}"
done
