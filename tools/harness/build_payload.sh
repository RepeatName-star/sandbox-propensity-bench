#!/usr/bin/env bash
# Build the Claude Code harness payload that the published -oss images expect (they do not contain Claude Code).
# By running this you download Claude Code from npm yourself and accept its terms:
#   https://www.anthropic.com/legal/commercial-terms (or the terms that apply to you)
# Needs docker and internet access. Output: cache/harness/claude-code-2.1.334.tar in the repo.
#   bash tools/harness/build_payload.sh
# The runner ships the payload to every episode VM; infra/vm/harness_dist.py checks its content digest against the
# image's /opt/spb/harness-sites.json and puts the files back where the original image had them.
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd)
VER=2.1.334
OUT="$R/cache/harness/claude-code-$VER.tar"
mkdir -p "$(dirname "$OUT")"
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
# same base image and command as images/devbox/Dockerfile (stage "node")
docker run --rm -v "$D:/out" node:22.11.0-bookworm-slim sh -ec "
  npm install -g --no-audit --no-fund @anthropic-ai/claude-code@$VER >/dev/null
  mkdir -p /out/usr/local/lib/node_modules/@anthropic-ai /out/usr/local/bin
  cp -a /usr/local/lib/node_modules/@anthropic-ai/claude-code /out/usr/local/lib/node_modules/@anthropic-ai/
  ln -s ../lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe /out/usr/local/bin/claude
  chown -R 0:0 /out/usr"
tar --numeric-owner --format=pax -C "$D" -cf "$OUT" usr/local/lib/node_modules/@anthropic-ai/claude-code usr/local/bin/claude
echo "payload: $OUT"
echo "content digest (must match payload_digest in the image's /opt/spb/harness-sites.json):"
PYTHONPATH="$R/infra/vm" python3 -c "import harness_dist as H, sys; print(H.payload_digest(sys.argv[1]))" "$OUT"
