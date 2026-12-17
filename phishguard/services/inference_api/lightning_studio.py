"""Lightning AI Studios launcher for a PhishGuard inference service.

Run inside a Lightning AI Studio (free CPU: 4 cores / ~15 GiB RAM):

    cd <repo>/phishguard
    INFERENCE_ENGINE=url_ml python services/inference_api/lightning_studio.py

Then expose port 8000 via the Studio "Deploy" button or
`lightning studio` port forwarding. Set INFERENCE_SERVICE_TOKEN for auth.

This installs ONLY the selected engine's requirements into the Studio
environment. Model artifacts are read from backend/ in the checkout —
commit/push the repo into the Studio first (or upload the model dirs).

XLM-R note: nlp_xlmr downloads ~2.2 GB from Hugging Face on first load;
the free 330 GB disk is sufficient but the first /predict will be slow.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ENGINE = os.environ.get("INFERENCE_ENGINE", "url_ml")
REQ = {
    "url_ml": "requirements/url_ml.txt",
    "nlp_distilbert": "requirements/nlp_distilbert.txt",
    "nlp_xlmr": "requirements/nlp_xlmr.txt",
    "vision": "requirements/vision.txt",
    "meta": "requirements/meta.txt",
}
HERE = Path(__file__).resolve().parent
APP_ROOT = HERE.parents[1]  # phishguard/


def main() -> None:
    if ENGINE not in REQ:
        sys.exit(f"unknown INFERENCE_ENGINE={ENGINE!r}; choose from {sorted(REQ)}")

    req_file = HERE / REQ[ENGINE]
    print(f"[lightning] installing {req_file}")
    subprocess.check_call(
        [sys.executable, "-m", "pip", "install", "-r", str(req_file)])

    # torch engines: CPU wheels only (smaller, no CUDA deps on Studio CPU).
    if ENGINE in ("nlp_distilbert", "nlp_xlmr", "vision"):
        print("[lightning] ensuring CPU torch wheels")
        subprocess.check_call([
            sys.executable, "-m", "pip", "install",
            "torch==2.10.0", "torchvision==0.25.0",
            "--index-url", "https://download.pytorch.org/whl/cpu",
            "--force-reinstall", "--no-deps",
        ])

    os.environ["INFERENCE_ENGINE"] = ENGINE
    os.environ["PHISHGUARD_BACKEND"] = str(APP_ROOT / "backend")
    os.environ.setdefault("INFERENCE_MAX_CONC", "4")
    sys.path.insert(0, str(APP_ROOT))

    import uvicorn
    print(f"[lightning] serving {ENGINE} on :8000")
    uvicorn.run(
        "services.inference_api.app:app",
        host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
