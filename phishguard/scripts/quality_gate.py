#!/usr/bin/env python3
"""F11 — PhishGuard local quality gate.

One command that runs the same checks CI enforces, locally, with honest
PASS / FAIL / SKIP reporting.  A SKIP is never counted as a pass.

Usage (from anywhere — paths are resolved relative to the repo):

    python phishguard/scripts/quality_gate.py            # default gate set
    python phishguard/scripts/quality_gate.py --full     # + full backend pytest
    python phishguard/scripts/quality_gate.py --android  # + Gradle compile check
    python phishguard/scripts/quality_gate.py --deps     # + dependency audits
    python phishguard/scripts/quality_gate.py --secrets-only

Default gates: backend lint+compile+smoke tests, frontend lint/tests/build,
extension tests, secret scan.  Requires: Python venv (backend/venv_win or
backend/.venv or system python with deps), Node.js for frontend/extension.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BACKEND = os.path.join(REPO_ROOT, "phishguard", "backend")
FRONTEND = os.path.join(REPO_ROOT, "phishguard", "frontend")
EXTENSION = os.path.join(REPO_ROOT, "phishguard", "extension")
ANDROID = os.path.join(REPO_ROOT, "phishguard", "android")

# Backend source dirs compiled/linted (tests excluded from lint scope, same
# as the CI ruff job; pytest covers them).
BACKEND_LINT_PATHS = [
    "main.py", "db.py", "phase2_store.py", "phase2_context.py", "extid.py",
    "advanced_module", "attack_surface_module", "behavior_module",
    "campaign_module", "compliance_module", "credential_module",
    "dashboard_module", "detector", "discovery_module", "document_module",
    "domain_module", "earlywarn_module", "email_module", "ensemble_module",
    "enterprise_module", "eval_module", "forensic_module", "graph_module",
    "hunt_module", "infra_module", "intelligence_module",
    "investigation_module", "ml", "netsec", "nlp", "predictive_module",
    "realtime_module", "registry", "soc_module", "vision_module",
]
BACKEND_COMPILE_PATHS = BACKEND_LINT_PATHS + ["tests", "scripts"]

# Fast, deterministic smoke set mirroring the highest-risk surfaces.
# `--full` runs the entire suite (same as CI).
BACKEND_SMOKE_TESTS = [
    "tests/test_health_status.py",
    "tests/test_chaos_failure_modes.py",
    "tests/test_reliability_pass.py",
    "tests/test_hitl.py",
    "tests/test_hitl_endpoints.py",
    "tests/test_url_sanitizer.py",
    "tests/test_audit_credential_leakage.py",
    "tests/test_audit_redirect_chain_leakage.py",
    "tests/test_compliance.py",
    "tests/test_realtime.py",
    "tests/test_m24_auth_hardening.py",
]

# Lint scope/rules live in backend/ruff.toml (E9,F821-F823,F841; tests and
# scripts excluded — pytest covers tests).  CI runs the same `ruff check .`.


@dataclass
class Result:
    name: str
    status: str          # PASS | FAIL | SKIP
    detail: str = ""
    command: str = ""


@dataclass
class Report:
    results: list[Result] = field(default_factory=list)

    def add(self, r: Result) -> None:
        self.results.append(r)
        icon = {"PASS": "PASS", "FAIL": "FAIL", "SKIP": "SKIP"}[r.status]
        print(f"[{icon}] {r.name}" + (f" — {r.detail}" if r.detail else ""))
        if r.command:
            print(f"       $ {r.command}")

    @property
    def failed(self) -> bool:
        return any(r.status == "FAIL" for r in self.results)


def run(cmd: list[str], cwd: str, env: dict | None = None,
        timeout: int = 1800) -> tuple[int, str]:
    """Run a command, return (exit_code, combined_output_tail)."""
    try:
        proc = subprocess.run(
            cmd, cwd=cwd, env=env, timeout=timeout,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace",
        )
        out = (proc.stdout or "").strip()
        tail = "\n".join(out.splitlines()[-15:])
        return proc.returncode, tail
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except FileNotFoundError as exc:
        return 127, str(exc)


def which(name: str) -> str | None:
    return shutil.which(name)


def npm_cmd() -> list[str]:
    npm = which("npm") or which("npm.cmd")
    return [npm] if npm else []


def python_for_backend() -> list[str]:
    """Prefer the project venv interpreter; fall back to this interpreter."""
    for cand in (
        os.path.join(BACKEND, "venv_win", "Scripts", "python.exe"),
        os.path.join(BACKEND, "venv_win", "bin", "python"),
        os.path.join(BACKEND, ".venv", "Scripts", "python.exe"),
        os.path.join(BACKEND, ".venv", "bin", "python"),
    ):
        if os.path.exists(cand):
            return [cand]
    return [sys.executable]


# ── Gates ────────────────────────────────────────────────────────────────────

def gate_backend_lint(report: Report) -> None:
    py = python_for_backend()
    ruff = py + ["-m", "ruff"]
    code, out = run(ruff + ["--version"], BACKEND, timeout=60)
    if code != 0:
        report.add(Result("backend: python lint (ruff)", "SKIP",
                          "ruff not installed — pip install ruff"))
        return
    cmd = ruff + ["check", "."]
    code, out = run(cmd, BACKEND)
    report.add(Result(
        "backend: python lint (ruff, ruff.toml scope)",
        "PASS" if code == 0 else "FAIL", out.splitlines()[-1] if out else "",
        " ".join(cmd)))


def gate_backend_compile(report: Report) -> None:
    py = python_for_backend()
    cmd = py + ["-m", "compileall", "-q"] + BACKEND_COMPILE_PATHS
    code, out = run(cmd, BACKEND)
    report.add(Result("backend: compileall", "PASS" if code == 0 else "FAIL",
                      out.splitlines()[-1] if out else "", " ".join(cmd)))


def gate_backend_tests(report: Report, full: bool) -> None:
    py = python_for_backend()
    tests = ["tests"] if full else BACKEND_SMOKE_TESTS
    cmd = py + ["-m", "pytest"] + tests + ["-x", "-q"]
    code, out = run(cmd, BACKEND, timeout=3600)
    name = "backend: pytest (full)" if full else "backend: pytest (smoke)"
    report.add(Result(name, "PASS" if code == 0 else "FAIL",
                      out.splitlines()[-1] if out else "", " ".join(cmd)))


def gate_frontend(report: Report) -> None:
    npm = npm_cmd()
    if not npm or not os.path.isdir(os.path.join(FRONTEND, "node_modules")):
        report.add(Result("frontend", "SKIP",
                          "node/npm or node_modules missing (run npm ci)"))
        return
    for script in ("lint", "test:status", "build"):
        cmd = npm + ["run", script]
        code, out = run(cmd, FRONTEND, timeout=900)
        report.add(Result(f"frontend: npm run {script}",
                          "PASS" if code == 0 else "FAIL",
                          out.splitlines()[-1] if out else "",
                          " ".join(cmd)))


def gate_extension(report: Report) -> None:
    npm = npm_cmd()
    # Extension has no runtime deps — `npm test` is plain `node --test`.
    if not npm:
        report.add(Result("extension", "SKIP", "node/npm not found"))
        return
    # Manifest sanity — cheap structural validation before unit tests.
    import json
    manifest_err = ""
    try:
        manifest = json.load(open(os.path.join(EXTENSION, "manifest.json")))
        ok = manifest.get("manifest_version") == 3 and manifest.get("background")
    except Exception as exc:
        ok = False
        manifest_err = str(exc)
    if not ok:
        report.add(Result("extension: manifest.json", "FAIL",
                          manifest_err or "invalid MV3 manifest"))
        return
    report.add(Result("extension: manifest.json", "PASS", "MV3 manifest valid"))
    cmd = npm + ["test"]
    code, out = run(cmd, EXTENSION, timeout=600)
    report.add(Result("extension: npm test", "PASS" if code == 0 else "FAIL",
                      out.splitlines()[-1] if out else "", " ".join(cmd)))


# ── Secret scan ─────────────────────────────────────────────────────────────

SECRET_SKIP_DIRS = {
    ".git", "node_modules", "venv", "venv_win", ".venv", "env", "dist",
    "build", "__pycache__", ".pytest_cache", "catboost_info", "eval_data",
    "release-delivery", ".gradle", "build",
}
# Dataset corpora contain synthetic token-shaped strings (phishing-sample
# fixtures) and test suites contain redaction-test literals — neither is a
# credential.  CI's gitleaks job still scans the full tree; this fallback is
# a fast local smoke check only.
SECRET_SKIP_PATH_FRAGMENTS = (
    os.path.join("nlp", "data"),
    os.path.join("eval_data"),
    os.path.join("tests"),
    os.path.join("test"),
)
SECRET_SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".exe",
    ".dll", ".so", ".bin", ".onnx", ".pt", ".safetensors", ".woff",
    ".woff2", ".jar", ".keystore", ".lock",
}
SECRET_ALLOWLIST = (".env.example", "secret_audit.py", "quality_gate.py")

HARD_PATTERNS = [
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("generic bearer secret", re.compile(
        r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)"
        r"\s*[:=]\s*['\"][A-Za-z0-9+/=_\-]{20,}['\"]")),
]


def _iter_repo_files():
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = [d for d in dirnames if d not in SECRET_SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext in SECRET_SKIP_EXT:
                continue
            if any(a in fn for a in SECRET_ALLOWLIST):
                continue
            full = os.path.join(dirpath, fn)
            norm = full.replace("/", os.sep)
            if any(frag.replace("/", os.sep) in norm for frag in
                   SECRET_SKIP_PATH_FRAGMENTS):
                continue
            yield full


def gate_secrets(report: Report) -> None:
    gitleaks = which("gitleaks") or which("gitleaks.exe")
    if gitleaks:
        code, out = run([gitleaks, "dir", REPO_ROOT, "--no-banner"],
                        REPO_ROOT, timeout=600)
        report.add(Result("secrets: gitleaks", "PASS" if code == 0 else "FAIL",
                          out.splitlines()[-1] if out else "",
                          f"{gitleaks} dir {REPO_ROOT}"))
        return
    findings = []
    for path in _iter_repo_files():
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                for i, line in enumerate(fh, 1):
                    for name, rx in HARD_PATTERNS:
                        if rx.search(line):
                            findings.append(
                                f"{os.path.relpath(path, REPO_ROOT)}:{i} [{name}]")
        except OSError:
            continue
    detail = f"{len(findings)} finding(s)" if findings else "clean"
    report.add(Result("secrets: pattern scan (gitleaks not installed)",
                      "FAIL" if findings else "PASS",
                      detail + (" — " + "; ".join(findings[:5]) if findings else "")))


def gate_android(report: Report) -> None:
    gradlew = (os.path.join(ANDROID, "gradlew.bat") if os.name == "nt"
               else os.path.join(ANDROID, "gradlew"))
    if not os.path.exists(gradlew):
        report.add(Result("android", "SKIP", "gradlew not found"))
        return
    if not (which("java") or which("java.exe")):
        report.add(Result("android", "SKIP", "no JDK on PATH"))
        return
    cmd = [gradlew, ":app:compileDebugKotlin", "--no-daemon", "-q"]
    code, out = run(cmd, ANDROID, timeout=3600)
    report.add(Result("android: compileDebugKotlin",
                      "PASS" if code == 0 else "FAIL",
                      out.splitlines()[-1] if out else "", " ".join(cmd)))


def gate_deps(report: Report) -> None:
    npm = npm_cmd()
    if not npm:
        report.add(Result("deps", "SKIP", "npm not found"))
        return
    for name, cwd in (("frontend", FRONTEND), ("extension", EXTENSION)):
        cmd = npm + ["audit", "--audit-level=high"]
        code, out = run(cmd, cwd, timeout=600)
        report.add(Result(f"deps: npm audit ({name})",
                          "PASS" if code == 0 else "FAIL",
                          out.splitlines()[-1] if out else "", " ".join(cmd)))
    pip_audit = python_for_backend() + ["-m", "pip_audit"]
    code, _ = run(pip_audit + ["--version"], BACKEND, timeout=60)
    if code == 0:
        cmd = pip_audit + ["-r", "requirements.txt", "--progress-spinner", "off"]
        code, out = run(cmd, BACKEND, timeout=900)
        report.add(Result("deps: pip-audit (backend)",
                          "PASS" if code == 0 else "FAIL",
                          out.splitlines()[-1] if out else "", " ".join(cmd)))
    else:
        report.add(Result("deps: pip-audit (backend)", "SKIP",
                          "pip-audit not installed"))


# ── CLI ──────────────────────────────────────────────────────────────────────

def main() -> int:
    ap = argparse.ArgumentParser(description="PhishGuard local quality gate")
    ap.add_argument("--full", action="store_true",
                    help="run the full backend pytest suite (CI parity)")
    ap.add_argument("--android", action="store_true",
                    help="also run Gradle compileDebugKotlin")
    ap.add_argument("--deps", action="store_true",
                    help="also run dependency vulnerability audits")
    ap.add_argument("--secrets-only", action="store_true")
    ap.add_argument("--backend-only", action="store_true")
    ap.add_argument("--frontend-only", action="store_true")
    args = ap.parse_args()

    report = Report()
    print(f"Quality gate — repo: {REPO_ROOT}\n")

    if args.secrets_only:
        gate_secrets(report)
    elif args.backend_only:
        gate_backend_lint(report)
        gate_backend_compile(report)
        gate_backend_tests(report, args.full)
    elif args.frontend_only:
        gate_frontend(report)
        gate_extension(report)
    else:
        gate_backend_lint(report)
        gate_backend_compile(report)
        gate_backend_tests(report, args.full)
        gate_frontend(report)
        gate_extension(report)
        gate_secrets(report)
        if args.android:
            gate_android(report)
        if args.deps:
            gate_deps(report)

    print()
    counts = {s: sum(1 for r in report.results if r.status == s)
              for s in ("PASS", "FAIL", "SKIP")}
    print(f"Summary: {counts['PASS']} passed, {counts['FAIL']} failed, "
          f"{counts['SKIP']} skipped")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())
