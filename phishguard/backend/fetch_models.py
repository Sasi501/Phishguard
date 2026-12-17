"""Fetch PhishGuard model artifacts at image build time with integrity checks.

Model bytes are NOT in git (gitignored). This script makes the Docker image
self-contained and reproducible:

1. If artifacts already exist in the build context (local dev, pre-seeded
   context) they are verified against deploy/oci/MODEL_MANIFEST.json.
2. Otherwise MODELS_ARTIFACT_URL + MODELS_ARTIFACT_SHA256 must point to a
   versioned tarball containing the missing trees (produced by
   deploy/oci/package_models.sh, published as a release/OCI Object Storage
   object). The tarball hash and every extracted file hash are verified.
3. Fallback for distilbert-base-uncased only: pinned-revision HF download.
   WARNING: only correct if nlp/models is stock base weights; if the
   authoritative model is fine-tuned, publish the artifact instead.

Exits non-zero on any verification failure — builds must not proceed with
unverified or missing models.
"""

import hashlib
import io
import json
import os
import sys
import tarfile
import urllib.request
import urllib.error

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
# Canonical copy lives inside the backend build context so Docker builds can
# verify artifacts. deploy/oci/README.md points here.
MANIFEST_PATH = os.path.join(BACKEND_DIR, "MODEL_MANIFEST.json")

# Pinned HF revision for the stock fallback path.
# Repo moved to the distilbert org namespace; sha is the main-branch commit.
HF_FALLBACK_REPO = "distilbert/distilbert-base-uncased"
HF_FALLBACK_REVISION = "12040accade4e8a0f71eabdb258fecc2e7e948be"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_manifest():
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def missing_entries(manifest):
    missing = []
    for m in manifest["models"]:
        # manifest paths are relative to phishguard/ repo root: "backend/..."
        rel = m["path"]
        if rel.startswith("backend/"):
            rel = rel[len("backend/"):]
        path = os.path.join(BACKEND_DIR, rel)
        if not os.path.exists(path):
            missing.append(m)
        elif sha256_file(path) != m["sha256"]:
            print(f"[fetch_models] HASH MISMATCH (existing file): {rel}", file=sys.stderr)
            sys.exit(2)
    return missing


def verify_tree(manifest):
    bad = []
    for m in manifest["models"]:
        rel = m["path"]
        if rel.startswith("backend/"):
            rel = rel[len("backend/"):]
        path = os.path.join(BACKEND_DIR, rel)
        if os.path.exists(path) and sha256_file(path) != m["sha256"]:
            bad.append(rel)
    return bad


def _auth_headers():
    """OCI17.1 — authenticated artifact download.

    The token is NEVER taken from an env var or ARG (those persist in image
    config/layers/logs). It is read from a file whose path comes from
    MODELS_ARTIFACT_TOKEN_FILE — inside Docker builds this is a BuildKit
    secret mount (/run/secrets/models_token); locally it can be any
    protected file. Missing/empty file simply means anonymous download.
    """
    # Exactly "application/octet-stream": GitHub's release-asset API only
    # issues the 302→binary redirect for this precise Accept value; adding
    # "*/*" makes it return 200 JSON metadata instead (OCI17.1 — the
    # sha256 check correctly failed closed on that response).
    headers = {"Accept": "application/octet-stream"}
    token_file = os.environ.get("MODELS_ARTIFACT_TOKEN_FILE")
    if token_file:
        try:
            with open(token_file, "r", encoding="utf-8") as f:
                token = f.read().strip()
        except OSError:
            token = ""
        if token:
            headers["Authorization"] = f"Bearer {token}"
    return headers


class _NoAuthRedirect(urllib.request.HTTPRedirectHandler):
    """Strip Authorization when a redirect crosses hosts — artifact CDNs
    (e.g. release-assets.githubusercontent.com) must never see the token."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            from urllib.parse import urlsplit
            if urlsplit(new.full_url).netloc != urlsplit(req.full_url).netloc:
                new.headers.pop("Authorization", None)
                new.unredirected_hdrs.pop("Authorization", None)
        return new


def _opener():
    return urllib.request.build_opener(_NoAuthRedirect)


def fetch_artifact(missing):
    url = os.environ.get("MODELS_ARTIFACT_URL")
    expected = os.environ.get("MODELS_ARTIFACT_SHA256")
    if not url or not expected:
        return False
    # Never log credentials — print only the scheme+host, not query/path
    # tokens some hosts embed in URLs.
    from urllib.parse import urlsplit
    safe_url = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}/…"
    print(f"[fetch_models] downloading artifact {safe_url}")
    req = urllib.request.Request(url, headers=_auth_headers())
    try:
        with _opener().open(req, timeout=300) as r:
            blob = r.read()
    except urllib.error.HTTPError as e:
        print(f"[fetch_models] artifact download failed: HTTP {e.code} "
              f"(check MODELS_ARTIFACT_TOKEN / repo permissions)",
              file=sys.stderr)
        sys.exit(10)
    digest = hashlib.sha256(blob).hexdigest()
    if digest != expected.lower():
        print(f"[fetch_models] artifact sha256 mismatch: {digest} != {expected}", file=sys.stderr)
        sys.exit(3)
    wanted = {m["path"] for m in missing}  # repo-relative "backend/..." paths
    extracted = 0
    # OCI29 — extraction-size limits. The artifact is sha256-verified, but a
    # corrupt/hostile tarball should still never fill the build disk:
    # per-member cap plus a total-extracted cap (generous vs the ~300MB
    # real artifact).
    max_member = int(os.environ.get("MODELS_MAX_MEMBER_BYTES", str(2 * 1024**3)))
    max_total = int(os.environ.get("MODELS_MAX_TOTAL_BYTES", str(4 * 1024**3)))
    total_written = 0
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                # isfile() is False for symlinks/hardlinks/devices — they
                # are skipped, never materialised on disk (OCI29).
                continue
            # OCI17.1 — extract ONLY artifacts that are actually missing.
            # Tracked files (e.g. ml/models/metrics.json) are already
            # hash-verified by missing_entries(); re-extracting them could
            # overwrite good LF bytes with CRLF working-tree bytes and
            # fail verification for a purely cosmetic reason.
            if member.name not in wanted:
                continue
            # tarball paths are "backend/..." to mirror manifest layout
            rel = member.name
            if rel.startswith("backend/"):
                rel = rel[len("backend/"):]
            # Path-traversal guard (OCI13): reject absolute paths and any
            # member that would escape BACKEND_DIR after normalization.
            norm = os.path.normpath(rel)
            if os.path.isabs(norm) or norm.startswith("..") or ".." in norm.split(os.sep):
                print(f"[fetch_models] rejected unsafe tar member: {member.name}",
                      file=sys.stderr)
                sys.exit(8)
            target = os.path.join(BACKEND_DIR, norm)
            if not os.path.abspath(target).startswith(os.path.abspath(BACKEND_DIR) + os.sep):
                print(f"[fetch_models] rejected escaping tar member: {member.name}",
                      file=sys.stderr)
                sys.exit(8)
            if member.size > max_member:
                print(f"[fetch_models] rejected oversized tar member "
                      f"({member.size} > {max_member}): {member.name}",
                      file=sys.stderr)
                sys.exit(8)
            if total_written + member.size > max_total:
                print(f"[fetch_models] rejected tar: total extraction would "
                      f"exceed {max_total} bytes", file=sys.stderr)
                sys.exit(8)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = tf.extractfile(member)
            written = 0
            with open(target, "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_member:
                        print(f"[fetch_models] member grew past size cap "
                              f"during extraction: {member.name}",
                              file=sys.stderr)
                        sys.exit(8)
                    out.write(chunk)
            total_written += written
            extracted += 1
    print(f"[fetch_models] artifact extracted ({extracted} files) and verified")
    return True


def hf_fallback(missing):
    """Download stock distilbert-base-uncased @ pinned revision.

    OCI13: this fallback is ONLY correct when nlp/models holds stock
    upstream weights. The production model is a LOCAL fine-tune
    (checkpoint-9, 6-sample training run) whose bytes cannot be reproduced
    from HF — the post-download manifest check will (correctly) fail the
    build. It is therefore opt-in via ALLOW_HF_FALLBACK=1 to prevent any
    impression that it can substitute for the real artifact."""
    if os.environ.get("ALLOW_HF_FALLBACK") != "1":
        print("[fetch_models] HF fallback disabled (set ALLOW_HF_FALLBACK=1 to "
              "override). The authoritative model is a local fine-tune — "
              "publish the model artifact instead.", file=sys.stderr)
        sys.exit(9)
    allowed = all(m["path"].startswith("backend/nlp/models/") for m in missing)
    if not allowed:
        print("[fetch_models] non-NLP artifacts missing and no artifact URL; cannot fallback",
              file=sys.stderr)
        sys.exit(4)
    try:
        from huggingface_hub import snapshot_download
        from transformers import DistilBertTokenizer, DistilBertForSequenceClassification
    except ImportError:
        print("[fetch_models] transformers not installed; cannot HF fallback", file=sys.stderr)
        sys.exit(5)
    print(f"[fetch_models] HF fallback: {HF_FALLBACK_REPO}@{HF_FALLBACK_REVISION}")
    snap = snapshot_download(HF_FALLBACK_REPO, revision=HF_FALLBACK_REVISION)
    model_dir = os.path.join(BACKEND_DIR, "nlp", "models")
    os.makedirs(model_dir, exist_ok=True)
    tok = DistilBertTokenizer.from_pretrained(snap)
    mdl = DistilBertForSequenceClassification.from_pretrained(snap, num_labels=2)
    tok.save_pretrained(model_dir)
    mdl.save_pretrained(model_dir)
    print("[fetch_models] HF fallback saved to nlp/models")


def main():
    manifest = load_manifest()
    missing = missing_entries(manifest)
    # extension/* artifacts are not part of the backend image — ignore them
    missing = [m for m in missing if m["path"].startswith("backend/")]
    if not missing:
        print("[fetch_models] all backend model artifacts present and verified")
        return
    print(f"[fetch_models] missing {len(missing)} backend artifacts")
    for m in missing:
        print(f"  - {m['path']} ({m['bytes']} bytes)")
    if not fetch_artifact(missing):
        hf_fallback(missing)
    bad = verify_tree(manifest)
    if bad:
        print(f"[fetch_models] post-fetch verification FAILED: {bad}", file=sys.stderr)
        sys.exit(6)
    still = [m for m in missing_entries(manifest) if m["path"].startswith("backend/")]
    if still:
        print(f"[fetch_models] still missing: {[m['path'] for m in still]}", file=sys.stderr)
        sys.exit(7)
    print("[fetch_models] all backend model artifacts verified")


if __name__ == "__main__":
    main()
