#!/usr/bin/env bash
# Package gitignored model artifacts into a versioned tarball for the
# MODELS_ARTIFACT_URL build path. Run from phishguard/ repo dir.
# Output: dist/models-<version>.tar.gz + .sha256 (publish both to the same
# artifact store; CI verifies the tarball hash then per-file manifest hashes).
set -euo pipefail
cd "$(dirname "$0")/../../.."   # -> phishguard/ (release -> oci -> deploy -> phishguard)
VERSION="${1:-$(git describe --tags --always 2>/dev/null || echo dev)}"
OUT="dist/models-${VERSION}.tar.gz"
mkdir -p dist

# OCI13 exclusions: self_healing_test/* are 5-byte registry self-test
# placeholders, not models; nlp/results (training checkpoints) and eval
# data are never packaged. Registry keeps meta_learner v1-v11 (v2/v11 are
# the real 240 KB artifacts; the rest are documented 5-byte placeholders
# preserved for version-history integrity).
tar -czf "$OUT" \
  --exclude='backend/registry/models/self_healing_test' \
  backend/ml/models \
  backend/nlp/models \
  backend/vision_module/models \
  backend/ensemble_module/models \
  backend/registry/models

# normalize name for artifact consumers (paths keep backend/ prefix)
sha256sum "$OUT" | awk '{print $1}' > "$OUT.sha256"
ls -la "$OUT" "$OUT.sha256"
echo "publish $OUT + $OUT.sha256 to the artifact store, then set:"
echo "  MODELS_ARTIFACT_URL=<url>  MODELS_ARTIFACT_SHA256=$(cat "$OUT.sha256")"
