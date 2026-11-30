"""
M28 — Credential Harvesting Behaviour Detection.

Correlates evidence across the Credential Guardian assessment, DOM metrics
and static JS findings to surface *behavioural* harvesting indicators that no
single detector sees alone. Evidence-only: emits signals with provenance;
never computes a score and never overrides Guardian's assessment.
"""

from typing import Any, Optional

from .contract import add_signal, base_result, finish, unavailable

DETECTOR_ID = "credential_behavior"


def _signal_ids(result: Optional[dict]) -> set[str]:
    if not result:
        return set()
    return {s.get("id", "").split("@")[0] for s in result.get("signals") or []}


def analyze_credential_behavior(
    guardian: Optional[dict],
    dom_result: Optional[dict],
    js_result: Optional[dict],
    page_url: str = "",
) -> dict[str, Any]:
    """Correlate credential-harvesting behavioural signals.

    ``guardian`` is the CredentialRiskEngine assessment dict,
    ``dom_result``/``js_result`` are sibling M28 detector results (may be None).
    """
    dom_metrics = (dom_result or {}).get("metrics") or {}
    guardian_status = (guardian or {}).get("analysis_status")
    has_credential_forms = bool(
        (guardian or {}).get("credential_forms")
        or dom_metrics.get("forms_with_password"))

    if guardian is None and dom_result is None:
        return unavailable(DETECTOR_ID, "no_credential_evidence")

    res = base_result(DETECTOR_ID)
    res["metrics"] = {
        "credential_forms": (guardian or {}).get("credential_forms"),
        "guardian_risk_score": (guardian or {}).get("overall_risk_score"),
        "guardian_analysis_status": guardian_status,
        "password_inputs": dom_metrics.get("password_input_count"),
        "external_form_action_hosts": dom_metrics.get("external_form_action_hosts") or [],
    }

    js_ids = _signal_ids(js_result)
    dom_ids = _signal_ids(dom_result)

    # ── Correlated: credential fields + JS exfil/collection patterns ────
    js_cred = "js_password_reference" in js_ids
    js_net = bool({"js_network_submission", "js_send_beacon"} & js_ids)
    if has_credential_forms and js_cred and js_net:
        add_signal(res, "credential_form_with_exfil_js", "high",
                   "Credential form(s) present AND script references password fields "
                   "with network-submission APIs — strong harvesting-behaviour correlation.",
                   {"guardian_forms": (guardian or {}).get("credential_forms"),
                    "password_inputs": dom_metrics.get("password_input_count")})
    elif has_credential_forms and js_cred:
        add_signal(res, "credential_form_with_js_handling", "medium",
                   "Credential form(s) handled by JavaScript — static analysis cannot "
                   "verify where values are sent.",
                   {})

    # ── Cross-origin credential submission (DOM evidence) ───────────────
    ext_hosts = dom_metrics.get("external_form_action_hosts") or []
    if ext_hosts and has_credential_forms:
        add_signal(res, "credentials_to_foreign_host", "high",
                   "Credential form(s) submit to host(s) outside the page's registrable domain.",
                   {"action_hosts": ext_hosts[:10]})

    # ── Form-action override via formaction attributes (Guardian detail) ─
    overrides = 0
    for fa in (guardian or {}).get("form_assessments") or []:
        url_ev = (fa or {}).get("url_evidence") or {}
        if (url_ev.get("formaction_overrides") or url_ev.get("has_formaction_override")):
            overrides += 1
    if overrides:
        add_signal(res, "formaction_override", "medium",
                   "Submit control(s) override the form action — destination may differ from the declared action.",
                   {"forms_with_override": overrides})

    # ── Hidden credential-adjacent fields ───────────────────────────────
    if dom_metrics.get("hidden_credential_input_count"):
        add_signal(res, "hidden_credential_fields", "medium",
                   "Hidden inputs with credential-like names may stage harvested data.",
                   {"count": dom_metrics.get("hidden_credential_input_count")})

    # ── Multiple password fields (account-checking / stuffing kits) ─────
    pw = dom_metrics.get("password_input_count") or 0
    if pw > 1:
        add_signal(res, "multiple_password_inputs", "medium",
                   "Multiple password inputs on one page — unusual for legitimate login.",
                   {"password_inputs": pw})

    # ── JS input capture + credential forms ─────────────────────────────
    if has_credential_forms and ("js_input_listeners" in js_ids or "js_input_handler_props" in js_ids):
        add_signal(res, "credential_page_with_input_capture", "medium",
                   "Credential page attaches keystroke/input listeners — possible "
                   "real-time credential interception.")

    # ── Guardian unavailable/failed is itself evidence about coverage ────
    if guardian_status in ("failed", "unavailable"):
        add_signal(res, "guardian_evidence_gap", "info",
                   f"Credential Guardian analysis status is '{guardian_status}'; "
                   "behavioural coverage is reduced.",
                   {"guardian_status": guardian_status})
        res["limitations"].append(
            "Guardian assessment unavailable — correlation ran on DOM/JS evidence only.")

    res["limitations"].extend([
        "Behavioural correlation is heuristic evidence composition — it does not "
        "execute page JavaScript or submit any data.",
        "Signals describe harvesting *behaviour patterns*, not confirmed credential theft.",
    ])
    return finish(res)
