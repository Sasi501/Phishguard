# G02 — Security & Config Audit

- **Secrets**: `backend/.env` untracked & gitignored; `.env.example`
  files contain placeholders only (verified during G01 scan).
- **No private keys/certs tracked**: `git ls-files` scan — none.
- **No debug credentials**: none introduced; no config changed.
- **Lockfiles**: `requirements-lock.txt`, `package-lock.json` ×2 —
  untouched; no dependency changes made, so no regeneration needed.
- **Remote executable JS**: none introduced; frontend deps unchanged
  (react, react-dom, i18next, react-i18next only).
- **Vendored ONNX WASM**: `extension/vendor/` + `model/` preserved
  byte-for-byte — offline inference intact.
- **Permissions/manifests**: unchanged.
- **Historical exposure**: none newly discovered; `Source Code/`
  removal does not affect history (still in git objects — noted, not
  rewritten per policy).

## .gitignore review

Already covers `venv*`, `__pycache__`, `.pytest_cache`, `node_modules`,
`.gradle`, `local.properties`, `nul`, `brain/`, env files (hardened in
G01). `prefs.xml`, `ui.py`, `ui_dump.xml` remain un-ignored strays —
left for user decision rather than guessing.
