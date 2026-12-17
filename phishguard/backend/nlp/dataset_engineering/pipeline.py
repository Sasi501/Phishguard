"""OCI25 — build the leakage-aware NLP phishing dataset.

Pipeline: acquire -> parse -> clean/redact -> dedup/cluster -> group -> split
-> stats/card/manifest. All dataset text is inert and untrusted; links are
never opened and attachments are never executed.
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import html
import json
import os
import quopri
import random
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .sources import SOURCES, Source, RawRecord, ensure_source, PARSERS, sha256_file

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_RAW_ROOT = os.path.join(BACKEND_DIR, "nlp", "data", "raw")
DEFAULT_OUT_ROOT = os.path.join(BACKEND_DIR, "nlp", "data", "engineered")

URL_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(?:https?://|www\.)[^\s<>'\")\]]+")
EMAIL_RE = re.compile(r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9])")
EMAIL_SPACED_RE = re.compile(r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9._%+-]+\s*@\s*[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![A-Za-z0-9])")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s().-]{7,}\d)(?!\w)")
CARD_RE = re.compile(r"(?<!\w)(?:\d[ -]?){13,19}(?!\w)")
DIGIT_RE = re.compile(r"\b\d[\d\s-]{5,}\d\b")
TAG_RE = re.compile(r"<[^>]+>")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
WS_RE = re.compile(r"[ \t]+")
NL_RE = re.compile(r"\n{3,}")

THREAT_CATEGORIES = {
    "phishing", "spam", "advance_fee_fraud", "phishing_long_context",
}
BENIGN_CATEGORIES = {
    "ham", "easy_ham", "hard_ham", "legitimate", "benign_transactional",
    "benign_long_context", "external_validation",
}


@dataclass
class Record:
    record_id: str
    source: str
    source_file: str
    source_id: str
    subject: str
    sender: str
    sender_domain: str
    sender_hash: str
    date: str
    body: str
    category: str
    label: int
    synthetic: str
    role: str
    text: str
    dedup_text: str
    dedup_sha256: str
    model_text_sha256: str
    url_count: int
    url_domains: list
    language: str
    language_source: str
    benign_subtype: str
    threat_category: str
    group_id: str = ""
    near_dup_group: str = ""
    campaign_key: str = ""
    template_key: str = ""
    split: str = ""
    drop_reason: str = ""
    kept_record_id: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def text_sha256(self) -> str:
        return self.model_text_sha256


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


def _domain(email_or_host: str) -> str:
    s = (email_or_host or "").strip().lower()
    if "@" in s:
        s = s.rsplit("@", 1)[1]
    s = s.split("/", 1)[0].split(":", 1)[0]
    if s.startswith("www."):
        s = s[4:]
    return s


def _sender_hash(sender: str) -> str:
    s = (sender or "").strip().lower()
    return _sha("sender|" + s)[:24] if s else ""


ENCODED_WORD_RE = re.compile(r"=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=")


def _decode_encoded_word(match: re.Match) -> str:
    charset, encoding, payload = match.groups()
    try:
        if encoding.lower() == "b":
            raw = base64.b64decode(payload, validate=False)
        else:
            raw = quopri.decodestring(payload.replace("_", " ").encode("ascii", "replace"))
        return raw.decode(charset or "utf-8", errors="replace")
    except Exception:
        return match.group(0)


def decode_mime_words(s: str) -> str:
    return ENCODED_WORD_RE.sub(_decode_encoded_word, s or "")


def clean_text(s: str) -> str:
    s = html.unescape(s or "")
    s = decode_mime_words(s)
    s = s.replace("\ufffd", " ")
    s = CONTROL_RE.sub(" ", s)
    s = s.replace("\r\n", "\n").replace("\r", "\n")
    lines = [WS_RE.sub(" ", ln).rstrip() for ln in s.split("\n")]
    s = "\n".join(lines)
    s = NL_RE.sub("\n\n", s).strip()
    return s


def _looks_like_html(s: str) -> bool:
    ls = s.lower()
    return ("<html" in ls or "<body" in ls or "<div" in ls or "<p>" in ls or "</" in s) and TAG_RE.search(s) is not None


def html_to_text(s: str) -> str:
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(s or "", "lxml")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    return soup.get_text(separator="\n")


def strip_quoted(s: str) -> str:
    """Drop reply-quote lines ('> ...') to reduce thread duplication."""
    out = []
    for ln in s.split("\n"):
        if ln.lstrip().startswith(">"):
            continue
        out.append(ln)
    return "\n".join(out)


def extract_url_info(text: str) -> tuple[int, list[str]]:
    domains = []
    for m in URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;:!?)]}")
        host = u.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        d = _domain(host)
        if d:
            domains.append(d)
    return len(domains), sorted(set(domains))[:20]


def _collapse_placeholders(s: str) -> str:
    for tag in ("EMAIL", "URL", "PHONE", "IP", "NUM", "CARD"):
        pat = re.compile(r"(<" + tag + r">(?:\s*[,;]?\s*<" + tag + r">)+)")
        while True:
            new = pat.sub("<" + tag + ">", s)
            if new == s:
                break
            s = new
    return s


def redact_pii(text: str) -> str:
    s = text or ""
    s = URL_RE.sub("<URL>", s)
    s = EMAIL_RE.sub("<EMAIL>", s)
    s = EMAIL_SPACED_RE.sub("<EMAIL>", s)
    s = IP_RE.sub("<IP>", s)
    s = CARD_RE.sub("<CARD>", s)
    s = PHONE_RE.sub("<PHONE>", s)
    s = DIGIT_RE.sub("<NUM>", s)
    return _collapse_placeholders(s)


def normalize_for_dedup(text: str) -> str:
    s = (text or "").lower()
    s = EMAIL_RE.sub(" <email> ", s)
    s = EMAIL_SPACED_RE.sub(" <email> ", s)
    s = URL_RE.sub(" <url> ", s)
    s = IP_RE.sub(" <ip> ", s)
    s = PHONE_RE.sub(" <phone> ", s)
    s = DIGIT_RE.sub(" <num> ", s)
    s = re.sub(r"[^a-z0-9_<>/=+\-\s]", " ", s)
    s = WS_RE.sub(" ", s)
    return s.strip()


def detect_language(text: str) -> tuple[str, str]:
    if not text:
        return "unknown", "empty"
    try:
        from langdetect import detect
        return detect(text[:2000]), "detected"
    except Exception:
        return "unknown", "unavailable"


def _benign_subtype(text: str, category: str, synthetic: str, extra: dict) -> str:
    t = (text or "").lower()
    topic = (extra.get("topic") or "").lower()
    cat = (category or "").lower()
    codered = {
        "password-reset": "password_reset",
        "payment-reminder": "invoice",
        "receipt": "receipt",
        "statement": "statement",
        "security-notice": "security_warning",
        "shipping": "shipping",
        "meeting-invite": "meeting",
        "conference": "meeting",
        "newsletter": "newsletter",
        "hr-notice": "hr_notice",
        "it-maintenance": "it_notice",
        "vendor-followup": "business",
    }
    if synthetic == "yes" and cat in codered:
        return codered[cat]
    if synthetic == "yes":
        if "mfa" in topic or "sso" in topic or "oauth" in topic or "api token" in topic:
            return "security_warning"
        if "invoice" in topic or "billing" in topic or "payment" in topic or "wire" in topic or "subscription" in topic:
            return "invoice"
        if "payroll" in topic:
            return "payment"
        if "vpn" in topic or "certificate" in topic or "security" in topic:
            return "security_warning"
        if "delivery" in topic or "customs" in topic or "package" in topic:
            return "shipping"
        if "calendar" in topic or "meeting" in topic:
            return "meeting"
        if "e-signature" in topic or "document" in topic:
            return "document"
        return "synthetic_benign"
    # Real ham: keyword heuristics (documented as topic tags, not ground truth).
    if re.search(r"password|reset your password|change your password", t):
        return "password_reset"
    if re.search(r"\botp\b|one[- ]time (pass)?code|verification code|security code", t):
        return "otp"
    if re.search(r"invoice|billing|payment|statement|receipt|remittance", t):
        return "invoice"
    if re.search(r"\bbank\b|account (balance|statement|activity)|transaction|debit|credit|wire transfer|direct deposit", t):
        return "banking"
    if re.search(r"security alert|unusual (sign|login|activity)|suspicious|new sign[- ]?in|login (attempt|activity)|verify your (account|identity)|account (has been )?(suspended|locked|limited)", t):
        return "security_warning"
    if re.search(r"order (has )?shipped|tracking|delivery|package", t):
        return "shipping"
    if re.search(r"meeting|calendar|invite|appointment|webinar", t):
        return "meeting"
    if re.search(r"newsletter|unsubscribe|digest|weekly|monthly", t):
        return "newsletter"
    return "other"


def prepare_record(raw: RawRecord, source: Source) -> Record | None:
    subject = clean_text(raw.subject or "")
    body = clean_text(raw.body or "")
    if _looks_like_html(body):
        body = clean_text(html_to_text(body))
    body = strip_quoted(body)
    # Drop empty/corrupt and obvious mailer-daemon internal records.
    if len(body.strip()) < 20 and len(subject.strip()) < 5:
        return None
    joined = (subject + "\n" + body).lower()
    if "mailer-daemon" in (raw.sender or "").lower() or "folder internal data" in joined or "this text is part of the internal format" in joined:
        return None
    url_count, url_domains = extract_url_info(subject + "\n" + body)
    model_body = redact_pii(body)
    model_subject = redact_pii(subject)
    text = f"Subject: {model_subject}\n\n{model_body}".strip() if model_subject else model_body.strip()
    if len(text) < 20:
        return None
    dedup_src = subject + "\n" + body
    dedup_text = normalize_for_dedup(dedup_src)
    if len(dedup_text) < 20:
        return None
    sender = (raw.sender or "").strip().lower()
    sender_domain = _domain(sender)
    lang, lang_src = (raw.extra.get("language") or "", "metadata") if raw.extra.get("language") else detect_language(text)
    if lang_src == "metadata" and not lang:
        lang, lang_src = detect_language(text)
    category = raw.category or "unknown"
    label = int(raw.label or 0)
    benign_subtype = _benign_subtype(subject + "\n" + body, category, raw.synthetic, raw.extra) if label == 0 else ""
    threat_category = category if label == 1 else ""
    rid = _sha(f"{raw.source}|{raw.source_file}|{raw.source_id}|{dedup_text[:400]}")[:20]
    return Record(
        record_id=rid,
        source=raw.source,
        source_file=raw.source_file,
        source_id=str(raw.source_id),
        subject=subject,
        sender=sender,
        sender_domain=sender_domain,
        sender_hash=_sender_hash(sender),
        date=raw.date or "",
        body=body[:20000],
        category=category,
        label=label,
        synthetic=raw.synthetic,
        role=source.role,
        text=text[:20000],
        dedup_text=dedup_text,
        dedup_sha256=_sha(dedup_text),
        model_text_sha256=_sha(text),
        url_count=url_count,
        url_domains=url_domains,
        language=lang or "unknown",
        language_source=lang_src,
        benign_subtype=benign_subtype,
        threat_category=threat_category,
        extra=dict(raw.extra or {}),
    )


class _UF:
    def __init__(self, n: int):
        self.p = list(range(n))

    def find(self, x: int) -> int:
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def union(self, a: int, b: int) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.p[rb] = ra


def cluster_near_duplicates(records: list[Record], threshold: float = 0.85, ngram_range=(1, 2), max_features: int = 60000, n_neighbors: int = 25) -> tuple[list[int], dict]:
    """Return cluster id per record using exact hash + TF-IDF cosine NN."""
    n = len(records)
    uf = _UF(n)
    # Exact normalized-text duplicates always share a cluster.
    first_by_hash = {}
    for i, r in enumerate(records):
        j = first_by_hash.get(r.dedup_sha256)
        if j is None:
            first_by_hash[r.dedup_sha256] = i
        else:
            uf.union(i, j)
    stats = {"exact_duplicate_links": n - len(first_by_hash), "near_pairs": 0, "sklearn": True}
    texts = [r.dedup_text for r in records]
    try:
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.neighbors import NearestNeighbors
        vec = TfidfVectorizer(analyzer="word", ngram_range=ngram_range, min_df=2,
                              max_features=max_features, lowercase=True, token_pattern=r"(?u)\b\w[\w<>/=+\-]*\b")
        X = vec.fit_transform(texts)
        if X.shape[0] > 1:
            nn = NearestNeighbors(metric="cosine", algorithm="brute", n_neighbors=min(n_neighbors + 1, n), n_jobs=-1)
            nn.fit(X)
            dists, idxs = nn.kneighbors(X)
            for i in range(n):
                for d, j in zip(dists[i][1:], idxs[i][1:]):
                    sim = 1.0 - float(d)
                    if sim >= threshold:
                        uf.union(i, int(j))
                        stats["near_pairs"] += 1
    except Exception as e:
        stats["sklearn"] = False
        stats["sklearn_error"] = str(e)
    roots = [uf.find(i) for i in range(n)]
    # Compress roots to sequential cluster ids.
    cmap = {}
    clusters = []
    for r in roots:
        if r not in cmap:
            cmap[r] = len(cmap)
        clusters.append(cmap[r])
    stats["clusters"] = len(cmap)
    stats["clustered_records"] = n
    return clusters, stats


def choose_representatives(records: list[Record], clusters: list[int], source_priority: dict[str, int]) -> tuple[list[Record], list[Record], dict]:
    by_cluster = defaultdict(list)
    for i, r in enumerate(records):
        by_cluster[clusters[i]].append(r)
    kept, dropped = [], []
    conflicts = 0
    for cid, members in by_cluster.items():
        labels = {m.label for m in members}
        if len(labels) > 1:
            conflicts += len(members)
            for m in members:
                m.drop_reason = "label_conflict_near_duplicate"
                m.near_dup_group = f"c{cid:06d}"
                dropped.append(m)
            continue
        # Deterministic best representative: prefer real sources, longer text, has subject.
        def score(m: Record):
            return (
                0 if m.synthetic == "yes" else 1,
                source_priority.get(m.source, 0),
                1 if m.subject else 0,
                min(len(m.text), 4000),
                -int(m.record_id, 16) if all(c in "0123456789abcdef" for c in m.record_id) else 0,
            )
        members_sorted = sorted(members, key=score, reverse=True)
        best = members_sorted[0]
        best.near_dup_group = f"c{cid:06d}"
        best.drop_reason = ""
        kept.append(best)
        for m in members_sorted[1:]:
            m.drop_reason = "near_duplicate"
            m.near_dup_group = f"c{cid:06d}"
            m.kept_record_id = best.record_id
            dropped.append(m)
    stats = {"clusters": len(by_cluster), "kept": len(kept), "dropped": len(dropped), "label_conflict_records": conflicts}
    return kept, dropped, stats


def _norm_words(s: str) -> str:
    s = (s or "").lower()
    s = re.sub(r"<email>|<url>|<num>|<ip>|<phone>", " ", s)
    s = re.sub(r"[^a-z0-9\s]", " ", s)
    return WS_RE.sub(" ", s).strip()


def compute_record_keys(records: list[Record]) -> None:
    for r in records:
        subj = _norm_words(r.subject)[:120]
        body_t = _norm_words(r.dedup_text)[:220]
        template_src = (subj + " " + body_t).strip()
        r.template_key = _sha("tpl|" + template_src)[:24] if template_src else ""
        r.campaign_key = _sha("cmp|" + r.sender_domain + "|" + subj)[:24] if (r.sender_domain and subj) else (r.template_key or "")


def assign_group_keys(records: list[Record], max_group_size: int = 1000) -> dict:
    """Union records sharing sender/campaign/template/near-dup keys."""
    n = len(records)
    uf = _UF(n)
    compute_record_keys(records)
    key_counts = Counter()
    key_lists = defaultdict(list)
    for i, r in enumerate(records):
        keys = []
        if r.near_dup_group:
            keys.append("nd|" + r.near_dup_group)
        if r.template_key:
            keys.append("tpl|" + r.template_key)
        if r.campaign_key:
            keys.append("cmp|" + r.campaign_key)
        if r.sender_hash:
            keys.append("snd|" + r.sender_hash)
        for k in keys:
            key_counts[k] += 1
            key_lists[k].append(i)
    skipped = {k for k, c in key_counts.items() if c > max_group_size}
    for k, idxs in key_lists.items():
        if k in skipped or len(idxs) < 2:
            continue
        first = idxs[0]
        for j in idxs[1:]:
            uf.union(first, j)
    roots = [uf.find(i) for i in range(n)]
    cmap = {}
    for i, root in enumerate(roots):
        if root not in cmap:
            cmap[root] = f"g{len(cmap):06d}"
        records[i].group_id = cmap[root]
    sizes = Counter(records[i].group_id for i in range(n))
    return {"groups": len(cmap), "max_group_size": max(sizes.values()) if sizes else 0,
            "skipped_oversize_keys": len(skipped), "key_counts": {k: c for k, c in key_counts.items() if c > max_group_size}}


def assign_splits(records: list[Record], seed: int = 25) -> dict:
    if not records:
        return {"method": "none", "splits": {}}
    try:
        from sklearn.model_selection import StratifiedGroupKFold
        y = [r.label for r in records]
        groups = [r.group_id for r in records]
        n_groups = len(set(groups))
        if n_groups >= 35:
            n_splits = 7
        elif n_groups >= 15:
            n_splits = 5
        else:
            n_splits = 3
        sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
        X = list(range(len(records)))
        fold_test = {}
        for fold, (_, te) in enumerate(sgkf.split(X, y, groups)):
            fold_test[fold] = set(int(i) for i in te)
        # fold 0 -> test, fold 1 -> val, remaining folds -> train.
        split_of_idx = {}
        for fold, idxs in fold_test.items():
            name = "test" if fold == 0 else ("val" if fold == 1 else "train")
            for i in idxs:
                split_of_idx[i] = name
        for i, r in enumerate(records):
            r.split = split_of_idx.get(i, "train")
        return {"method": f"StratifiedGroupKFold(n_splits={n_splits}, seed={seed}); fold0=test, fold1=val, rest=train",
                "n_splits": n_splits}
    except Exception as e:
        # Deterministic fallback: hash group_id into train/val/test.
        rng = random.Random(seed)
        uniq = sorted({r.group_id for r in records})
        rng.shuffle(uniq)
        n = len(uniq)
        test_g = set(uniq[: max(1, int(n * 0.15))])
        val_g = set(uniq[len(test_g): len(test_g) + max(1, int(n * 0.15))])
        for r in records:
            r.split = "test" if r.group_id in test_g else ("val" if r.group_id in val_g else "train")
        return {"method": f"hash fallback (sklearn unavailable: {e})"}


def _write_csv(path: str, rows: list[Record], fields: list[str]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in rows:
            row = {}
            for k in fields:
                v = getattr(r, k, "")
                if k == "url_domains":
                    v = "|".join(v or [])
                elif isinstance(v, (list, dict)):
                    v = json.dumps(v, ensure_ascii=False)
                row[k] = v
            w.writerow(row)


def _counts(records: list[Record], key: str) -> dict:
    return dict(Counter(getattr(r, key, "") for r in records).most_common())


def build_stats(records: list[Record], dropped: list[Record], quarantined: list[Record], split_info: dict, cluster_stats: dict, group_stats: dict, artifacts: dict, sources: list[Source], cfg: dict) -> dict:
    by_role = defaultdict(list)
    for r in records:
        by_role[r.role].append(r)
    core = by_role.get("core", [])
    splits = defaultdict(list)
    for r in core:
        splits[r.split].append(r)
    def dist(rs):
        c = Counter(r.label for r in rs)
        return {"n": len(rs), "label_0": c.get(0, 0), "label_1": c.get(1, 0)}
    lengths = sorted(len(r.text) for r in core) or [0]
    q = lambda p: lengths[min(len(lengths) - 1, int(p * (len(lengths) - 1)))]
    # Cross-split key overlap audit (keys skipped for oversize groups may legitimately overlap).
    def overlap_for(attr):
        m = defaultdict(set)
        for r in core:
            v = getattr(r, attr)
            if v:
                m[v].add(r.split)
        return sum(1 for v in m.values() if len(v) > 1)
    overlaps = {
        "sender_hash_keys_in_multiple_splits": overlap_for("sender_hash"),
        "template_keys_in_multiple_splits": overlap_for("template_key"),
        "campaign_keys_in_multiple_splits": overlap_for("campaign_key"),
    }
    eval_overlap = {"exact_dedup_sha256": 0, "template_key": 0, "sender_hash": 0}
    core_hashes = {r.dedup_sha256 for r in core}
    core_tpl = {r.template_key for r in core if r.template_key}
    core_snd = {r.sender_hash for r in core if r.sender_hash}
    eval_records = [r for rs in by_role.values() for r in rs if r.role != "core"]
    for r in eval_records:
        if r.dedup_sha256 in core_hashes:
            eval_overlap["exact_dedup_sha256"] += 1
        if r.template_key in core_tpl:
            eval_overlap["template_key"] += 1
        if r.sender_hash in core_snd:
            eval_overlap["sender_hash"] += 1
    group_splits = defaultdict(set)
    for r in core:
        group_splits[r.group_id].add(r.split)
    stats = {
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "config": cfg,
        "sources": [
            {"name": s.name, "license": s.license, "version": s.version,
             "release_date": s.release_date, "role": s.role, "urls": list(s.urls),
             "artifacts": artifacts.get(s.name, [])}
            for s in sources
        ],
        "records": {
            "parsed_valid": len(records),
            "parsed_before_dedup": len(records) + len(dropped),
            "dropped": len(dropped),
            "quarantined_label_conflicts": len(quarantined),
            "by_role": {k: len(v) for k, v in by_role.items()},
            "core": dist(core),
            "splits": {k: dist(v) for k, v in splits.items()},
            "by_source": _counts(records, "source"),
            "parsed_by_source": _counts(records + dropped, "source"),
            "by_category": _counts(records, "category"),
            "by_synthetic": _counts(records, "synthetic"),
            "by_language_top": dict(Counter(r.language for r in records).most_common(15)),
            "benign_subtype": _counts([r for r in records if r.label == 0], "benign_subtype"),
            "threat_category": _counts([r for r in records if r.label == 1], "threat_category"),
            "text_chars": {"min": lengths[0], "p50": q(0.5), "p90": q(0.9), "p99": q(0.99), "max": lengths[-1]},
            "url_count_mean": round(sum(r.url_count for r in records) / max(1, len(records)), 3),
        },
        "dedup": cluster_stats,
        "grouping": group_stats,
        "leakage": {
            "split_method": split_info,
            "groups_with_multiple_splits": sum(1 for v in group_splits.values() if len(v) > 1),
            "total_groups": len(group_splits),
            **overlaps,
            "eval_overlap_with_core": eval_overlap,
        },
    }
    return stats


def write_dataset_card(path: str, stats: dict, sources: list[Source]) -> None:
    rec = stats["records"]
    lines = [
        "# PhishGuard NLP Email/Text Dataset Card (OCI25)",
        "",
        "## Summary",
        f"- Generated: {stats['generated_utc']}",
        f"- Valid records: {rec['parsed_valid']} (core={rec['by_role'].get('core', 0)}, external_eval={rec['by_role'].get('external_eval', 0)})",
        f"- Core class distribution: {rec['core']}",
        f"- Splits: {rec['splits']}",
        "- Label semantics: `label=1` = threat (phishing/spam/fraud), `label=0` = legitimate/ham. Granular `category`, `threat_category`, and `benign_subtype` preserve the distinction between phishing, spam, and hard-benign mail.",
        "",
        "## Sources, licenses, and versions",
        "| Source | Role | License | Version / release | Notes |",
        "|---|---|---|---|---|",
    ]
    for s in sources:
        lines.append(f"| `{s.name}` | {s.role} | {s.license} | {s.version} | {s.notes} |")
    lines += [
        "",
        "## Schema",
        "`text` (model input, PII-redacted), `label`, `category`, `benign_subtype`, `threat_category`, `source`, `language`, `split_group`, `record_id`, `text_sha256`.",
        "",
        "## Cleaning and safety",
        "- HTML converted to text; quoted reply lines removed; control characters stripped.",
        "- PII redaction: email addresses, URLs, IPs, phone-like numbers, card-like digit sequences, and long digit sequences are replaced by `<EMAIL>`, `<URL>`, `<IP>`, `<PHONE>`, `<CARD>`, `<NUM>` tokens. Sender domains are retained only as metadata for grouping, not as raw addresses.",
        "- Dataset content is inert: no links opened, no attachments executed, no remote fetches embedded in records.",
        "- Dedup: exact normalized-text hash plus TF-IDF cosine near-duplicate clustering; label-conflicting clusters are quarantined.",
        "- Leakage control: train/val/test assigned by `StratifiedGroupKFold` over union-find groups built from sender, campaign, template, and near-duplicate keys.",
        "",
        "## Limitations",
        "- SpamAssassin/Ling-Spam corpora are English and dated (1990s-2005); Nazario phishing spans 2005-2017. Temporal drift is expected.",
        "- `benign_subtype` for real ham is a keyword heuristic, not a curated label.",
        "- Synthetic sources (Tamarillo, codered) are external-eval only and are not mixed into core train/val/test.",
        "- This card documents dataset readiness only; it does not claim model accuracy.",
        "",
    ]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main() -> int:
    ap = argparse.ArgumentParser(description="OCI25 NLP phishing dataset pipeline")
    ap.add_argument("--raw-root", default=DEFAULT_RAW_ROOT)
    ap.add_argument("--out", default="")
    ap.add_argument("--sources", nargs="*", default=None, help="subset of source names")
    ap.add_argument("--seed", type=int, default=25)
    ap.add_argument("--near-dup-threshold", type=float, default=0.85)
    ap.add_argument("--max-group-size", type=int, default=1000)
    ap.add_argument("--force-download", action="store_true")
    ap.add_argument("--skip-download", action="store_true", help="use only files already present under raw-root")
    args = ap.parse_args()

    sources = [s for s in SOURCES if args.sources is None or s.name in args.sources]
    if not sources:
        print("[dataset] no sources selected", file=sys.stderr)
        return 2
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = args.out or os.path.join(DEFAULT_OUT_ROOT, f"run-{stamp}")
    os.makedirs(out_dir, exist_ok=True)
    artifacts = {}

    # Acquisition + parsing.
    records: list[Record] = []
    parse_errors = Counter()
    for src in sources:
        try:
            if args.skip_download:
                # Use existing local artifacts only; still record source URLs for provenance.
                paths = []
                if src.kind == "tar.bz2_multi":
                    pairs = [(os.path.basename(u.split("?")[0]), u) for u in src.urls]
                else:
                    pairs = list(zip(src.local_paths, src.urls))
                for rel, url in pairs:
                    p = os.path.join(args.raw_root, "spamassassin", rel) if src.kind == "tar.bz2_multi" else os.path.join(args.raw_root, rel)
                    if os.path.exists(p):
                        paths.append({"path": p, "sha256": sha256_file(p), "bytes": os.path.getsize(p), "url": url})
                artifacts[src.name] = paths
            else:
                artifacts[src.name] = ensure_source(src, args.raw_root, force=args.force_download)
            parser = PARSERS[src.parser]
            for art in artifacts[src.name]:
                p = art["path"]
                raws = parser(p)
                for raw in raws:
                    rec = prepare_record(raw, src)
                    if rec is None:
                        parse_errors[f"{src.name}:empty_or_corrupt"] += 1
                        continue
                    rec.role = src.role
                    records.append(rec)
        except Exception as e:
            parse_errors[f"{src.name}:fatal:{type(e).__name__}"] += 1
            print(f"[dataset] {src.name} failed: {e}", file=sys.stderr)

    core_records = [r for r in records if r.role == "core"]
    eval_records = [r for r in records if r.role != "core"]

    # Dedup/cluster on core records only (external eval kept intact but overlap-audited).
    clusters, cluster_stats = cluster_near_duplicates(core_records, threshold=args.near_dup_threshold)
    source_priority = {"nazario_phishing": 5, "spamassassin_public": 4, "lingspam": 3}
    kept_core, dropped_core, rep_stats = choose_representatives(core_records, clusters, source_priority)
    quarantined = [r for r in dropped_core if r.drop_reason == "label_conflict_near_duplicate"]
    # Compute template/campaign keys for eval records so overlap with core can be audited.
    compute_record_keys(eval_records)

    group_stats = assign_group_keys(kept_core, max_group_size=args.max_group_size)
    split_info = assign_splits(kept_core, seed=args.seed)

    all_kept = kept_core + eval_records
    stats = build_stats(all_kept, dropped_core, quarantined, split_info, {**cluster_stats, **rep_stats}, group_stats, artifacts, sources,
                        {"seed": args.seed, "near_dup_threshold": args.near_dup_threshold,
                         "max_group_size": args.max_group_size, "raw_root": os.path.abspath(args.raw_root),
                         "python": sys.version.split()[0]})
    stats["parse_errors"] = dict(parse_errors)

    # Write outputs.
    fields = ["record_id", "text", "label", "category", "benign_subtype", "threat_category",
              "source", "source_file", "language", "language_source", "synthetic", "role",
              "group_id", "near_dup_group", "campaign_key", "template_key", "split",
              "sender_domain", "url_count", "url_domains", "text_sha256", "date"]
    for split in ("train", "val", "test"):
        rows = [r for r in kept_core if r.split == split]
        _write_csv(os.path.join(out_dir, f"{split}.csv"), rows, fields)
    eval_dir = os.path.join(out_dir, "external_eval")
    for r in eval_records:
        pass
    by_eval_source = defaultdict(list)
    for r in eval_records:
        by_eval_source[r.source].append(r)
    for name, rows in by_eval_source.items():
        _write_csv(os.path.join(eval_dir, f"{name}.csv"), rows, fields)
    _write_csv(os.path.join(eval_dir, "combined.csv"), eval_records, fields)
    os.makedirs(os.path.join(out_dir, "audit"), exist_ok=True)
    _write_csv(os.path.join(out_dir, "audit", "dropped_duplicates.csv"), dropped_core, fields)
    _write_csv(os.path.join(out_dir, "quarantine_label_conflicts.csv"), quarantined, fields)

    with open(os.path.join(out_dir, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, indent=2, ensure_ascii=False)
    leakage_report = {
        "leakage": stats["leakage"],
        "dedup": stats["dedup"],
        "grouping": stats["grouping"],
        "core_distribution": stats["records"]["core"],
        "split_distribution": stats["records"]["splits"],
        "parse_errors": stats.get("parse_errors", {}),
    }
    with open(os.path.join(out_dir, "leakage_report.json"), "w", encoding="utf-8") as f:
        json.dump(leakage_report, f, indent=2, ensure_ascii=False)
    with open(os.path.join(out_dir, "sources.json"), "w", encoding="utf-8") as f:
        json.dump([{"name": s.name, "kind": s.kind, "urls": list(s.urls), "local_paths": list(s.local_paths),
                    "license": s.license, "version": s.version, "release_date": s.release_date,
                    "role": s.role, "notes": s.notes} for s in sources], f, indent=2, ensure_ascii=False)
    write_dataset_card(os.path.join(out_dir, "dataset_card.md"), stats, sources)
    # Output file hashes.
    out_hashes = {}
    for root, _, files in os.walk(out_dir):
        for fn in files:
            p = os.path.join(root, fn)
            rel = os.path.relpath(p, out_dir)
            if rel in ("manifest.json",):
                continue
            out_hashes[rel.replace(os.sep, "/")] = sha256_file(p)
    manifest = {
        "milestone": "OCI25",
        "generated_utc": stats["generated_utc"],
        "config": stats["config"],
        "sources": stats["sources"],
        "outputs": out_hashes,
        "counts": {"valid_records": len(all_kept), "core": len(kept_core), "eval": len(eval_records),
                   "dropped": len(dropped_core), "quarantined": len(quarantined)},
        "safety": "Dataset text is inert/untrusted; no links opened; no attachments executed.",
    }
    with open(os.path.join(out_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    print(f"[dataset] wrote {out_dir}")
    print(f"[dataset] core={len(kept_core)} eval={len(eval_records)} dropped={len(dropped_core)} quarantined={len(quarantined)}")
    for split in ("train", "val", "test"):
        print(f"[dataset] {split}: {sum(1 for r in kept_core if r.split == split)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
