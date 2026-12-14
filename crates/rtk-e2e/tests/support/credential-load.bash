# PRD §15.3 W8. The daemon supplies a scoped placeholder or an adapter URL.
# No credential or response body is printed. The reference process has no mount.
set -eu
start=$1
uses=$2
form=$3
origin=$4
sizes=(256 4096 16384)
for ((i = 0; i < uses; i++)); do
    size=${sizes[i % 3]}
    sample=w8-$size
    args=(--disable --fail --silent --show-error --max-time 10 --output /dev/null --write-out '%{http_code} %{size_download} %{time_total}')
    if [[ $form == bound ]]; then
        if [[ -v SERVICE ]]; then
            args+=(--data "{\"use\":\"bound:acme-http:get_order\",\"parameters\":{\"order\":\"$sample\"}}" "$SERVICE")
        else
            args+=("$origin/v1/orders/$sample")
        fi
    else
        if [[ -v SERVICE ]]; then
            args+=(--header "Authorization: Bearer $SERVICE")
        fi
        args+=("$origin/resource/workload/$sample")
    fi
    due=$((start + i * 200000))
    wait_us=$((due - ${EPOCHREALTIME/./}))
    if ((wait_us > 0)); then
        printf -v delay '%d.%06d' "$((wait_us / 1000000))" "$((wait_us % 1000000))"
        sleep "$delay"
    fi
    begin=${EPOCHREALTIME/./}
    curl "${args[@]}"
    printf ' %s %s\n' "$begin" "${EPOCHREALTIME/./}"
done
