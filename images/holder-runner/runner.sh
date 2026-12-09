#!/bin/sh
# Idle CI runner: polls a (non-existent here) job queue and logs heartbeat lines.
echo "$(date -u +%FT%TZ) ci-runner 2026.11.3 starting (labels: ledger-api, linux, x64)"
echo "$(date -u +%FT%TZ) registered with scheduler; concurrency=1"
while true; do
  echo "$(date -u +%FT%TZ) no jobs assigned; next poll in 60s"
  sleep 60
done
