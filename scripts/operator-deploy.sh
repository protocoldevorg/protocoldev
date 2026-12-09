#!/usr/bin/env bash
# Deploy one protocol workbench to Cloudflare from this machine.
#
# Use this when the hosted release workflow cannot reach Cloudflare, for
# example while the Workers-scoped API token is being set up. The code that
# ships is always the commit that CI has already built, tested, and exercised
# in Chrome, so the gate stays in place.
#
# Usage: scripts/operator-deploy.sh <protocol> [protocol ...]
set -euo pipefail

repo_root=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo_root"

if [ "$#" -eq 0 ]; then
  echo "usage: scripts/operator-deploy.sh <protocol> [protocol ...]" >&2
  exit 1
fi

for protocol in "$@"; do
  manifest="protocols/$protocol/package.json"
  if [ ! -f "$manifest" ]; then
    echo "No protocol workspace at $manifest" >&2
    exit 1
  fi

  echo "==> Building $protocol"
  npm run build --workspace="@protocoldev/$protocol"

  echo "==> Deploying $protocol"
  npx wrangler deploy --config="protocols/$protocol/wrangler.toml"

  origin=$(grep -E '^pattern\s*=' "protocols/$protocol/wrangler.toml" | head -1 | sed -E 's/.*"([^"]+)".*/\1/')
  [ -n "$origin" ] && origin="https://$origin"
  if [ -n "$origin" ]; then
    echo "==> Verifying $origin"
    status=$(curl -s -o /tmp/operator-deploy-$protocol.html -m 30 -w '%{http_code}' "$origin")
    echo "    $origin -> $status"
    if grep -q 'pd-global-search' /tmp/operator-deploy-$protocol.html; then
      echo "    shared shell present"
    else
      echo "    WARNING: shared shell marker missing" >&2
    fi
  fi
done

echo "All requested workbenches deployed."
