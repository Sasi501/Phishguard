"""OCI17.2 — acceptance-script recovery regression guards.

Source-scan tests pinning the fixes for run 49844797508:

* buildx >=0.37.2 bake fs-entitlement failure on the compose-generated
  secret temp file must be neutralised via COMPOSE_BAKE=false and
  BUILDX_BAKE_ENTITLEMENTS_FS=0 (script-scoped env only).
* A failed `docker compose build` must abort immediately — the previous
  `{ ...; echo build_end; } || fail` group masked the build's exit status
  behind the trailing echo, so the script polled health for 15 minutes.
* `docker compose up -d` must be guarded so a failed up cannot fall
  through to readiness polling.
* Failure paths must emit sanitized diagnostics (no secret values).
"""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[3]
SCRIPT = (ROOT / "phishguard" / "deploy" / "oci" / "release"
          / "oci17_acceptance.sh").read_text(encoding="utf-8")


def test_bake_delegation_disabled_for_secret_file_entitlement():
    assert "export COMPOSE_BAKE=false" in SCRIPT
    assert "export BUILDX_BAKE_ENTITLEMENTS_FS=0" in SCRIPT


def test_build_exit_status_is_not_masked():
    # The build command group must be followed IMMEDIATELY by rc capture —
    # no echo may run between `docker compose build` and `BUILD_RC=$?`.
    m = re.search(
        r"\{ time docker compose build; \}[^\n]*\nBUILD_RC=\$\?", SCRIPT)
    assert m, "build rc must be captured directly after the build group"
    assert 'fail "compose build failed' in SCRIPT


def test_compose_up_is_guarded():
    assert re.search(r"if ! docker compose up -d .*\| tee", SCRIPT), \
        "compose up -d must abort on failure (pipefail propagates)"


def test_failure_paths_emit_diagnostics():
    for label in ("build-failure", "up-failure", "backend-not-ready",
                  "frontend-not-ready"):
        assert f'diagnose "{label}"' in SCRIPT, label
    assert "sanitize_stream" in SCRIPT
    # every known secret value must be redacted
    for var in ("MODELS_ARTIFACT_TOKEN", "MONGO_ROOT_PASSWORD",
                "MONGO_APP_PASSWORD", "APP_SECRET_KEY", "ADMIN_API_KEY"):
        assert var in SCRIPT


def test_secret_file_still_chmod_600_and_never_logged():
    assert "chmod 600 \"$TOKEN_FILE\"" in SCRIPT
    assert "content not logged" in SCRIPT


def test_frontend_nginx_has_minimum_caps_for_startup():
    """Run 49866995916: frontend crash-looped — nginx master needs
    CHOWN/SETUID/SETGID even with cap_drop:ALL (workers still drop to
    uid 101). Pin the minimal cap_add inside the frontend service block."""
    compose = (ROOT / "phishguard" / "deploy" / "oci"
               / "docker-compose.yml").read_text(encoding="utf-8")
    fe = compose.split("\n  frontend:", 1)[1].split("\n  caddy:", 1)[0]
    assert "cap_drop: [ALL]" in fe
    assert "cap_add: [CHOWN, SETUID, SETGID]" in fe


def test_ephemeral_env_includes_app_user_password():
    """Run 49963356652: compose config failed — OCI29 made
    MONGO_APP_PASSWORD required but the generated .env lacked it."""
    assert "MONGO_APP_PASSWORD=$(openssl rand -hex 24)" in SCRIPT


def test_app_user_auth_probe_and_init_fallback():
    """Run 49964108073: backend persistence reachable:false — app user
    auth must be probed early, and the init script must handle both
    pre-auth and post-auth mongo init phases."""
    assert "mongo-app-auth-failure" in SCRIPT
    init = (ROOT / "phishguard" / "deploy" / "oci" / "mongo" / "init"
            / "01-app-user.sh").read_text(encoding="utf-8")
    assert "retrying without credentials" in init
    assert "authenticationDatabase admin" in init


def test_persistence_failure_fails_the_run():
    """A FAIL in the mongo persistence check must produce a nonzero exit,
    not just a log line."""
    assert "PERSIST_RC=1" in SCRIPT
    assert "PHASE1_RC > 0 ? PHASE1_RC : PERSIST_RC" in SCRIPT
