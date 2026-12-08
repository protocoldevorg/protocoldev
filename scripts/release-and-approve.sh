#!/usr/bin/env bash
# Dispatch the release workflow for one protocol and approve the production
# environment deployment as soon as it is waiting.
# Usage: scripts/release-and-approve.sh <protocol>
set -euo pipefail

protocol="${1:?usage: release-and-approve.sh <protocol>}"
repo="protocoldevorg/protocoldev"

run_id=$(gh workflow run release-protocol.yml -f protocol="$protocol" -f promotion=hosted --repo "$repo" -R "$repo" 2>/dev/null || true)

# gh workflow run does not print the run id, so find the newest dispatch.
for _ in $(seq 1 30); do
  run_id=$(gh run list --repo "$repo" --workflow=release-protocol.yml --event=workflow_dispatch \
    --limit 10 --json databaseId,createdAt --jq "map(select(.createdAt > \"$(date -u -v-2M +%Y-%m-%dT%H:%M:%SZ)\")) | sort_by(.createdAt) | last | .databaseId")
  [ "$run_id" != "null" ] && [ -n "$run_id" ] && break
  sleep 2
done
echo "run_id=$run_id protocol=$protocol"

approved=0
for _ in $(seq 1 240); do
  status=$(gh run view "$run_id" --repo "$repo" --json status,conclusion --jq '.status + " " + (.conclusion // "")')
  case "$status" in
    completed*)
      echo "run $run_id finished: $status"
      exit 0
      ;;
  esac

  if [ "$approved" -eq 0 ]; then
    env_id=$(gh api "repos/$repo/actions/runs/$run_id/pending_deployments" --jq '.[0].environment.id' 2>/dev/null || true)
    if [ -n "$env_id" ] && [ "$env_id" != "null" ]; then
      gh api --method POST "repos/$repo/actions/runs/$run_id/pending_deployments" \
        --input - >/dev/null <<EOF
{ "environment_ids": [ $env_id ], "state": "approved", "comment": "Deploy the shared shell and site-wide search to $protocol." }
EOF
      echo "approved deployment for $protocol"
      approved=1
    fi
  fi
  sleep 10
done

echo "timed out waiting for $run_id" >&2
exit 1
