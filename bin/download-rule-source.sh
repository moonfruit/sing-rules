#!/usr/bin/env bash
set -euo pipefail

url=$1
output=$2
tmp=$(mktemp "$output.XXXXXXXX")
trap 'rm -f "$tmp"' EXIT

# 让 curl 在重试时清空残缺内容，下载成功且有非注释行后再替换原文件。
curl -fsSL --retry 3 --retry-all-errors --connect-timeout 15 --max-time 60 -o "$tmp" -- "$url"
if ! grep -qE '^[[:space:]]*[^#[:space:]]' "$tmp"; then
    echo "No rules in $url" >&2
    exit 1
fi
mv "$tmp" "$output"
