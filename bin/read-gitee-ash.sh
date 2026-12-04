#!/usr/bin/env bash
set -euo pipefail

output=${1:?expected output path}
api=https://gitee.com/api/v5/repos/moonfruit/private
auth="Authorization: Bearer ${GITEE_TOKEN:?missing GITEE_TOKEN}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Pin both files to the same snapshot if the branch moves during the download.
commit=$(curl -fsSL -H "$auth" "$api/branches/ash" | jq -er '.commit.sha | select(test("^[0-9a-f]{40}$"))')
curl -fsSL -H "$auth" "$api/raw/ash.b64?ref=$commit" -o "$tmp/body"
test -s "$tmp/body"
status=$(curl -sSL -H "$auth" "$api/raw/ash.b64.info?ref=$commit" -o "$tmp/info" -w '%{http_code}')
case "$status" in
    200) mv "$tmp/info" "$output.info" ;;
    404) rm -f "$output.info" ;;
    *) echo "ash: fetching subscription metadata returned HTTP $status" >&2; exit 1 ;;
esac
mv "$tmp/body" "$output"
echo "ash: loaded Gitee snapshot $commit"
