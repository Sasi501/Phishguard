"""M30 — HTML attachment analysis.

Parses HTML with stdlib ``html.parser`` only: extracts links, forms,
scripts and iframes as evidence. No scripts are executed, no external
resources are fetched, no DOM is rendered.
"""

import re
from html.parser import HTMLParser
from typing import Any

from . import limits


class _HTMLProbe(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self.forms: list[dict] = []
        self.scripts = 0
        self.iframes = 0
        self.password_fields = 0
        self._current_form: dict | None = None
        self._anchor_href = ""
        self._anchor_text: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self._anchor_href = a["href"]
            self._anchor_text = []
        elif tag == "form":
            self._current_form = {
                "action": a.get("action") or "",
                "method": (a.get("method") or "get").lower(),
            }
            self.forms.append(self._current_form)
        elif tag == "input" and a.get("type", "").lower() == "password":
            self.password_fields += 1
            if self._current_form is not None:
                self._current_form["has_password"] = True
        elif tag == "script":
            self.scripts += 1
        elif tag == "iframe":
            self.iframes += 1
            src = a.get("src") or ""
            if src:
                self.links.append((src, "iframe"))
        elif tag == "img" and a.get("src"):
            pass  # images are not fetched; counted via resource hints only

    def handle_endtag(self, tag):
        if tag == "a" and self._anchor_href:
            text = "".join(self._anchor_text).strip()[:200]
            self.links.append((self._anchor_href[:2000], text))
            self._anchor_href = ""
            self._anchor_text = []
        elif tag == "form":
            self._current_form = None

    def handle_data(self, data):
        if self._anchor_href:
            self._anchor_text.append(data)


def analyze_html(data: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "detector_id": "html_attachment", "detector_version": "1.0.0",
        "status": "completed", "signals": [], "limitations": [],
        "links": [], "forms": [], "scripts": 0, "iframes": 0,
        "password_fields": 0, "extracted_text": "", "body_urls_raw": [],
    }
    signals = result["signals"]
    text = data[:limits.MAX_HTML_BYTES].decode("utf-8", "replace")
    if len(data) > limits.MAX_HTML_BYTES:
        result["limitations"].append("HTML truncated to 2 MB for analysis.")

    probe = _HTMLProbe()
    try:
        probe.feed(text)
        probe.close()
    except Exception:
        result["status"] = "partial"
        result["limitations"].append("HTML parse completed with recoverable errors.")

    result["scripts"] = probe.scripts
    result["iframes"] = probe.iframes
    result["password_fields"] = probe.password_fields
    result["forms"] = probe.forms[:50]
    result["links"] = probe.links[:limits.MAX_HTML_LINKS]

    http_links = [(h, t) for h, t in probe.links
                  if h.lower().startswith(("http://", "https://", "//"))]
    result["body_urls_raw"] = [h if h.startswith("http") else "https:" + h
                               for h, _ in http_links][:limits.MAX_URLS_REPORTED]
    # Form actions are submission targets — treat http(s) ones as URLs too.
    for form in probe.forms:
        act = (form.get("action") or "").strip()
        if act.lower().startswith(("http://", "https://")) and \
                act not in result["body_urls_raw"]:
            result["body_urls_raw"].append(act[:2000])

    # Strip tags for a text sample (bounded, no script bodies trusted).
    no_scripts = re.sub(r"(?is)<script.*?</script>", " ", text)
    no_tags = re.sub(r"(?s)<[^>]+>", " ", no_scripts)
    result["extracted_text"] = re.sub(r"\s+", " ", no_tags).strip()[:limits.MAX_PDF_TEXT_CHARS]

    if probe.password_fields:
        signals.append({"id": "html_password_fields", "severity": "high",
                        "detail": f"HTML contains {probe.password_fields} password "
                                  "input field(s) — possible credential harvesting page.",
                        "evidence": {"count": probe.password_fields}})
    for form in probe.forms:
        action = (form.get("action") or "").strip()
        if action and action.lower().startswith(("javascript:", "data:")):
            signals.append({"id": "html_dangerous_form_action", "severity": "high",
                            "detail": f"Form action uses dangerous scheme: {action[:120]}",
                            "evidence": {"action": action[:200]}})
        elif action and form.get("has_password") and not action.lower().startswith(
                ("http://", "https://", "/", "./", "?")):
            signals.append({"id": "html_external_form_action", "severity": "medium",
                            "detail": f"Password form posts to unusual action '{action[:120]}'.",
                            "evidence": {"action": action[:200]}})
    if probe.iframes:
        signals.append({"id": "html_iframes", "severity": "low",
                        "detail": f"HTML embeds {probe.iframes} iframe(s).",
                        "evidence": {"count": probe.iframes}})
    if probe.scripts > 20:
        signals.append({"id": "html_many_scripts", "severity": "low",
                        "detail": f"HTML contains {probe.scripts} script tags.",
                        "evidence": {"count": probe.scripts}})
    if re.search(r"verify your account|confirm your (password|identity)|enter (your )?(otp|one[- ]time)",
                 result["extracted_text"], re.I):
        signals.append({"id": "html_credential_language", "severity": "medium",
                        "detail": "HTML text contains credential-request language.",
                        "evidence": {}})
    return result
