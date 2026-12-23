#!/usr/bin/env bash
# SentinelLite log shipper
# Watches a log file and sends every new line to the SIEM's /ingest endpoint.
# Usage: bash agent/shipper.sh /path/to/logfile

set -eo pipefail

# ---------- Settings ----------
LOG_FILE="${1:?Usage: shipper.sh /path/to/logfile}"
API_URL="${SENTINEL_URL:-http://127.0.0.1:8000}/ingest"
API_KEY="${SENTINEL_API_KEY:?Set SENTINEL_API_KEY first (run: source backend/.env)}"
BATCH_SIZE=20        # send once we have this many lines...
FLUSH_SECONDS=2      # ...or after this many quiet seconds

batch=()


# ----- Send the current batch to the API -------
send_batch() {
    if [ ${#batch[@]} -eq 0 ]; then 
    return
    fi

    json=$(printf '%s\n' "${batch[@]}" |
        python3 -c 'import sys, json; print(json.dumps({"lines": sys.stdin.read().splitlines()}))')

    if response=$(curl -sS -f -X POST "$API_URL" \
        -H "Content-Type: application/json" \
        -H "X-API-Key: $API_KEY" \
        --data-binary "$json"); then
        echo "[shipper] sent ${#batch[@]} line(s) -> $response"
        batch=()
    else
        echo "[shipper] send failed, keeping ${#batch[@]} line(s) to retry" >&2
    fi
}

# ------------- Main loop ----------
echo "[shipper] watching $LOG_FILE -> $API_URL (Ctrl+C to stop)"

tail -n 0 -F "$LOG_FILE" | while true; do
    if IFS= read -r -t "$FLUSH_SECONDS" line; then
        batch+=("$line")
        if [ ${#batch[@]} -ge "$BATCH_SIZE" ]; then
            send_batch
        fi
    else
        send_batch
    fi
done