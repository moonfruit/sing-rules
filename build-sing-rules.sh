#!/usr/bin/env bash
set -euo pipefail
BIN=$(dirname "$(realpath "${BASH_SOURCE[0]}")")

title() {
    local title="* $1 *"
    # shellcheck disable=SC2155
    local line=$(printf "%.s*" $(seq ${#title}))
    echo "$line"
    echo "$title"
    echo "$line"
}

mkdir -p rules
cd rules

title "Cleaning working directory"
rm -fv ./*.db ./*.json ./*.srs

title "Converting geo from v2ray to sing"
geo convert ip -i v2ray -o sing -f geoip.db "$BIN/dat/geoip.dat"
geo convert site -i v2ray -o sing -f geosite.db "$BIN/dat/geosite.dat"

title "Exporting geo as sing rule sets"
"$BIN/geo-to-sing-rules.py"
rm -f geoip.db geosite.db

"$BIN/build-fakeip-filter.sh" https://raw.githubusercontent.com/juewuy/ShellCrash/refs/heads/dev/public/fake_ip_filter.list

title "Downloading clash rules"
CLASH=$(mktemp -d)
mkdir -p "$CLASH"
echo ">>> $CLASH"
(cd "$CLASH" && "$BIN/clash-download.sh" "$BIN/clash-list.txt")

title "Merging clash rules to sing rule sets"
"$BIN/clash-merge.sh" "$CLASH"
"$BIN/clash-merge.sh" --enable-process "$BIN/config"

title "Merging bt-trackers to fakeip-bypass and direct rule sets"
BT_LIST=$(mktemp)
trap 'rm -f "$BT_LIST"' EXIT
grep -oE '^[a-z]+://[^:/]+' "$BIN/dat/bt-trackers.txt" \
    | sed -E 's|^[a-z]+://||' \
    | grep -vE '^([0-9]{1,3}\.){3}[0-9]{1,3}$' \
    | sort -u \
    | sed 's/^/DOMAIN,/' >"$BT_LIST"
echo "Extracted $(wc -l < "$BT_LIST") domains"
"$BIN/clash-to-sing-rules.py" "$BT_LIST" fakeip-bypass.json
"$BIN/clash-to-sing-rules.py" "$BT_LIST" direct.json

# .exclude 按原始 JSON 行排除域名，所有合并和排除完成后才能精简。
title "Optimize domain rules"
"$BIN/optimize-rule-sets.py" ./*.json

title "Compile sing rule sets"
for JSON in *.json; do
    echo "Compiling $JSON"
    sing-box rule-set format -w "$JSON" >/dev/null 2>&1
    sing-box rule-set compile "$JSON"
done

cd ..
if [[ -d private ]]; then
    title "Publishing sing rule sets"
    rm -fr private/rules
    cp -r rules private
fi
