#!/usr/bin/env bash
# Appendix E5. Disposable SQLite database, random loopback port, no operator keys.
set -euo pipefail
image=shlinkio/shlink@sha256:88f29e07c885b8cd3edf90b636a4bd74d2f5511fe8ff35d0c73491e1367090d8
id=$(docker run -d -p 127.0.0.1::8080 -e DEFAULT_DOMAIN=example.invalid -e IS_HTTPS_ENABLED=false -e AUTO_RESOLVE_TITLES=false "$image")
trap 'docker rm -fv "$id" >/dev/null' EXIT
base=http://$(docker port "$id" 8080/tcp)/rest
version=$(curl -fsS --retry 30 --retry-all-errors --retry-delay 1 "$base/health" | jq -er .version)
echo "Shlink $version"
[[ $version == 4.5.0 ]]
key() {
    docker exec "$id" shlink api-key:generate --author-only --no-interaction --no-ansi |
        awk -F'"' '/Generated API key/ {print $2}'
}
owner=$(key)
other=$(key)
[[ -n $owner && -n $other && $owner != "$other" ]]
call() {
    local reply
    reply=$(printf 'X-Api-Key: %s\n' "$1" | curl -sS --max-time 15 -H @- -H 'Content-Type: application/json' \
        -X "$2" "$base/v3/short-urls$3" -w '%{http_code}' "${@:4}")
    status=${reply: -3}
    body=${reply%???}
    echo "$2 $3 $status" >&2
}
check() {
    [[ $status == 2?? ]] && jq -e "$1" <<<"$body" >/dev/null || exit 1
}
denied() {
    [[ $status == 404 || $status == 403 ]]
}
call "$owner" POST '' -d '{"longUrl":"https://example.invalid/first","customSlug":"sample"}'
check '.shortCode == "sample"'
call "$other" GET ''
check '.shortUrls.data == []'
call "$other" GET /sample
denied
call "$other" GET /sample/visits
denied
edit='{"longUrl":"https://example.invalid/edited"}'
call "$other" PATCH /sample -d "$edit"
denied
call "$other" DELETE /sample
denied
call "$owner" GET ''
check '.shortUrls.data[0].shortCode == "sample"'
call "$owner" GET /sample
check '.longUrl == "https://example.invalid/first"'
call "$owner" GET /sample/visits
check '.visits.data == []'
call "$owner" PATCH /sample -d "$edit"
check '.longUrl == "https://example.invalid/edited"'
call "$owner" DELETE /sample
[[ $status == 204 ]]
call "$owner" GET /sample
[[ $status == 404 ]]
