"""Source registry and raw parsers for the OCI25 NLP dataset pipeline.

Every source is treated as inert, untrusted text. Parsers never open links,
never execute attachments, and never fetch remote content embedded in records.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import tarfile
import tempfile
from dataclasses import dataclass, field
from email import message_from_bytes
from email.header import decode_header, make_header
from email.utils import parseaddr
from html import unescape
from typing import Iterable, Iterator

import requests

# OCI29 — per-member decompression cap for tar readers (500 MiB is far
# above any legitimate single message in these corpora).
_MAX_TAR_MEMBER_BYTES = 500 * 1024 * 1024

csv.field_size_limit(20_000_000)
USER_AGENT = {"User-Agent": "phishguard-oci25-dataset/1.0 (research; defensive)"}
TIMEOUT = 120


@dataclass(frozen=True)
class Source:
    name: str
    kind: str  # csv | jsonl | tar.gz | tar.bz2_multi
    urls: tuple[str, ...]
    local_paths: tuple[str, ...]  # relative to raw_root
    license: str
    version: str
    release_date: str
    role: str  # core | external_eval | eval_only
    parser: str
    max_mb: float = 25.0
    notes: str = ""


@dataclass
class RawRecord:
    source: str
    source_file: str
    source_id: str
    subject: str
    sender: str
    date: str
    body: str
    category: str
    label: int  # 1 = threat (phishing/spam/fraud), 0 = legitimate/ham
    synthetic: str = "no"  # no | yes | mixed | unknown
    extra: dict = field(default_factory=dict)


SOURCES: tuple[Source, ...] = (
    Source(
        name="nazario_phishing",
        kind="csv",
        urls=("https://zenodo.org/records/8339691/files/Nazario.csv?download=1",),
        local_paths=("zenodo_8339691/Nazario.csv",),
        license="CC-BY-4.0",
        version="Phishing Email Curated Datasets, Zenodo record 8339691 v1 (2023-09-13), DOI 10.5281/zenodo.8339691",
        release_date="2023-09-13",
        role="core",
        parser="nazario_csv",
        max_mb=20,
        notes="Hand-classified phishing corpus (Nazario). Contains real phishing mail; labels are corpus-asserted.",
    ),
    Source(
        name="spamassassin_public",
        kind="tar.bz2_multi",
        urls=(
            "https://spamassassin.apache.org/old/publiccorpus/20021010_easy_ham.tar.bz2",
            "https://spamassassin.apache.org/old/publiccorpus/20021010_hard_ham.tar.bz2",
            "https://spamassassin.apache.org/old/publiccorpus/20021010_spam.tar.bz2",
            "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2",
            "https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham_2.tar.bz2",
            "https://spamassassin.apache.org/old/publiccorpus/20030228_hard_ham.tar.bz2",
            "https://spamassassin.apache.org/old/publiccorpus/20030228_spam.tar.bz2",
            "https://spamassassin.apache.org/old/publiccorpus/20030228_spam_2.tar.bz2",
            "https://spamassassin.apache.org/old/publiccorpus/20050311_spam_2.tar.bz2",
        ),
        local_paths=(),
        license="SpamAssassin public mail corpus; copyright remains with original senders; distributed for spam-filter research/evaluation",
        version="Apache SpamAssassin publiccorpus snapshots 2002-10-10 through 2005-03-11",
        release_date="2002-10-10/2005-03-11",
        role="core",
        parser="spamassassin_tar",
        max_mb=30,
        notes="easy_ham/hard_ham = legitimate; spam = unsolicited bulk mail. hard_ham is the difficult-benign subset.",
    ),
    Source(
        name="lingspam",
        kind="tar.gz",
        urls=("http://www.aueb.gr/users/ion/data/lingspam_public.tar.gz",),
        local_paths=("lingspam/lingspam_public.tar.gz",),
        license="Public research corpus; cite Androutsopoulos et al., ECML 2000",
        version="lingspam_public (readme last updated 2003-07-30)",
        release_date="2000-07/2003-07-30",
        role="core",
        parser="lingspam_tar",
        max_mb=20,
        notes="Uses only lingspam_public/bare (lemmatiser/stop-list disabled). spmsg* = spam; all other files = legitimate.",
    ),
    Source(
        name="phishing_validation_zenodo",
        kind="csv",
        urls=("https://zenodo.org/records/13474746/files/Phishing_validation_emails.csv?download=1",),
        local_paths=("zenodo_13474746/Phishing_validation_emails.csv",),
        license="CC-BY-4.0",
        version="Phishing validation emails dataset, Zenodo record 13474746 v1 (2024-08-29), DOI 10.5281/zenodo.13474745",
        release_date="2024-08-29",
        role="external_eval",
        parser="validation_csv",
        max_mb=2,
        notes="Author-described held-out validation set; mix of real communications and synthetic templates. Used for external evaluation only, never for training splits.",
    ),
    Source(
        name="tamarillo_agent_phishing",
        kind="jsonl_multi",
        urls=(
            "https://huggingface.co/datasets/Tamarillo/agent-phishing-scam-2026/resolve/main/data/train.jsonl",
            "https://huggingface.co/datasets/Tamarillo/agent-phishing-scam-2026/resolve/main/data/validation.jsonl",
        ),
        local_paths=("tamarillo/train.jsonl", "tamarillo/validation.jsonl"),
        license="Apache-2.0",
        version="Hugging Face dataset Tamarillo/agent-phishing-scam-2026, main branch accessed 2026-12-16",
        release_date="2026",
        role="external_eval",
        parser="tamarillo_jsonl",
        max_mb=20,
        notes="Synthetic multilingual benchmark (10 languages). Only modality=email rows are used. Reserved for multilingual and hard-negative evaluation; not mixed into core train/val/test.",
    ),
    Source(
        name="codered_synthetic_examples",
        kind="csv",
        urls=("https://huggingface.co/datasets/codered-learning/synthetic-phishing-email-examples/resolve/main/ai-phishing-email-examples.csv",),
        local_paths=("codered/synthetic-phishing-email-examples.csv",),
        license="CC-BY-4.0",
        version="Hugging Face dataset codered-learning/synthetic-phishing-email-examples, main branch accessed 2026-12-16",
        release_date="2026",
        role="external_eval",
        parser="codered_csv",
        max_mb=2,
        notes="Small synthetic category probe covering password-reset, invoice/payment, security-notice and similar hard-benign categories. External evaluation only.",
    ),
)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url: str, dest: str, max_mb: float) -> tuple[str, int]:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    max_bytes = int(max_mb * 1024 * 1024)
    h = hashlib.sha256()
    n = 0
    tmp = dest + ".part"
    try:
        with requests.get(url, headers=USER_AGENT, timeout=TIMEOUT, stream=True) as r:
            r.raise_for_status()
            cl = r.headers.get("content-length")
            if cl and int(cl) > max_bytes:
                raise ValueError(f"{url} content-length {cl} exceeds cap {max_bytes}")
            with open(tmp, "wb") as f:
                for chunk in r.iter_content(1 << 20):
                    if not chunk:
                        continue
                    n += len(chunk)
                    if n > max_bytes:
                        raise ValueError(f"{url} exceeded cap {max_bytes} bytes")
                    h.update(chunk)
                    f.write(chunk)
        os.replace(tmp, dest)
        return h.hexdigest(), n
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def ensure_source(src: Source, raw_root: str, force: bool = False) -> list[dict]:
    """Return [{path, sha256, bytes, url}] for every local artifact of src."""
    out = []
    if src.kind == "tar.bz2_multi":
        local_dir = os.path.join(raw_root, "spamassassin")
        os.makedirs(local_dir, exist_ok=True)
        for url in src.urls:
            name = os.path.basename(url.split("?")[0])
            dest = os.path.join(local_dir, name)
            if force or not os.path.exists(dest):
                digest, nbytes = _download(url, dest, src.max_mb)
            else:
                digest, nbytes = sha256_file(dest), os.path.getsize(dest)
            out.append({"path": dest, "sha256": digest, "bytes": nbytes, "url": url})
        return out

    for url, rel in zip(src.urls, src.local_paths):
        dest = os.path.join(raw_root, rel)
        if force or not os.path.exists(dest):
            digest, nbytes = _download(url, dest, src.max_mb)
        else:
            digest, nbytes = sha256_file(dest), os.path.getsize(dest)
        out.append({"path": dest, "sha256": digest, "bytes": nbytes, "url": url})
    return out


# ─── raw parsers ────────────────────────────────────────────────────────────

def _clean_header_value(v: str) -> str:
    try:
        return str(make_header(decode_header(v or ""))).strip()
    except Exception:
        return (v or "").strip()


def _extract_email_address(v: str) -> str:
    return parseaddr(v or "")[1].strip().lower()


def _charset(msg, default: str = "utf-8") -> str:
    payload = msg.get_payload() if hasattr(msg, "get_payload") else None
    charset = msg.get_content_charset() if hasattr(msg, "get_content_charset") else None
    if charset:
        return charset
    if isinstance(payload, str):
        return default
    return default


def _html_to_text(html: str) -> str:
    from bs4 import BeautifulSoup
    soup = BeautifulSoup(html or "", "lxml")
    for tag in soup(["script", "style", "noscript"]):
        tag.decompose()
    return soup.get_text(separator="\n")


def _extract_email_body(msg) -> str:
    texts, htmls = [], []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            if ctype not in ("text/plain", "text/html"):
                continue
            try:
                payload = part.get_payload(decode=True)
            except Exception:
                payload = None
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                s = payload.decode(charset, errors="replace")
            except (LookupError, UnicodeDecodeError):
                s = payload.decode("utf-8", errors="replace")
            if ctype == "text/plain":
                texts.append(s)
            else:
                htmls.append(s)
    else:
        try:
            payload = msg.get_payload(decode=True)
        except Exception:
            payload = None
        charset = msg.get_content_charset() or "utf-8"
        if payload is not None:
            try:
                s = payload.decode(charset, errors="replace")
            except (LookupError, UnicodeDecodeError):
                s = payload.decode("utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                htmls.append(s)
            else:
                texts.append(s)
        else:
            try:
                s = msg.get_payload()
            except Exception:
                s = ""
            if isinstance(s, str):
                if msg.get_content_type() == "text/html":
                    htmls.append(s)
                else:
                    texts.append(s)
    if texts:
        return "\n".join(texts)
    if htmls:
        return _html_to_text("\n".join(htmls))
    return ""


def _parse_eml_bytes(data: bytes) -> tuple[str, str, str, str]:
    msg = message_from_bytes(data)
    subject = _clean_header_value(msg.get("Subject", ""))
    sender = _extract_email_address(msg.get("From", ""))
    date = (msg.get("Date", "") or "").strip()
    body = _extract_email_body(msg)
    return subject, sender, date, body


def _sid(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8", "replace")).hexdigest()[:16]


def iter_nazario_csv(path: str) -> Iterator[RawRecord]:
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for i, row in enumerate(csv.DictReader(f)):
            try:
                label = int(float(row.get("label") or 0))
            except Exception:
                continue
            subject = (row.get("subject") or "").strip()
            body = (row.get("body") or "").strip()
            sender = _extract_email_address(row.get("sender") or "")
            date = (row.get("date") or "").strip()
            yield RawRecord(
                source="nazario_phishing",
                source_file=os.path.basename(path),
                source_id=f"row{i}",
                subject=subject,
                sender=sender,
                date=date,
                body=body,
                category="phishing",
                label=label,
                synthetic="no",
                extra={"urls_field": row.get("urls") or ""},
            )


def iter_validation_csv(path: str) -> Iterator[RawRecord]:
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for i, row in enumerate(reader):
            text = (row.get("Email Text") or "").strip()
            etype = (row.get("Email Type") or "").strip().lower()
            label = 1 if "phishing" in etype else 0
            yield RawRecord(
                source="phishing_validation_zenodo",
                source_file=os.path.basename(path),
                source_id=f"row{i}",
                subject="",
                sender="",
                date="",
                body=text,
                category="external_validation",
                label=label,
                synthetic="mixed",
                extra={},
            )


def iter_spamassassin_tar(path: str) -> Iterator[RawRecord]:
    with tarfile.open(path, "r:bz2") as tf:
        for m in tf:
            if not m.isfile():
                continue
            parts = [p for p in m.name.replace("\\", "/").split("/") if p]
            if len(parts) < 2:
                continue
            top = parts[0].lower()
            if "spam" in top:
                category, label = "spam", 1
            elif "hard_ham" in top:
                category, label = "hard_ham", 0
            elif "easy_ham" in top or "ham" in top:
                category, label = "easy_ham", 0
            else:
                continue
            # OCI29 — bound per-member decompression: these are dev-pipeline
            # readers but a corrupt/hostile tarball must not exhaust RAM.
            if m.size > _MAX_TAR_MEMBER_BYTES:
                continue
            data = tf.extractfile(m).read()
            subject, sender, date, body = _parse_eml_bytes(data)
            yield RawRecord(
                source="spamassassin_public",
                source_file=os.path.basename(path),
                source_id=m.name,
                subject=subject,
                sender=sender,
                date=date,
                body=body,
                category=category,
                label=label,
                synthetic="no",
                extra={},
            )


def iter_lingspam_tar(path: str) -> Iterator[RawRecord]:
    with tarfile.open(path, "r:gz") as tf:
        for m in tf:
            if not m.isfile():
                continue
            name = m.name.replace("\\", "/")
            if "/bare/" not in name:
                continue
            base = name.rsplit("/", 1)[-1].lower()
            if not base.endswith(".txt"):
                continue
            spam = "spmsg" in base
            if m.size > _MAX_TAR_MEMBER_BYTES:
                continue
            raw = tf.extractfile(m).read().decode("utf-8", errors="replace")
            lines = raw.splitlines()
            subject = ""
            body_lines = lines
            if lines and lines[0].lower().startswith("subject:"):
                subject = lines[0].split(":", 1)[1].strip()
                body_lines = lines[1:]
            body = "\n".join(body_lines).strip()
            yield RawRecord(
                source="lingspam",
                source_file=name,
                source_id=name,
                subject=subject,
                sender="",
                date="",
                body=body,
                category="spam" if spam else "ham",
                label=1 if spam else 0,
                synthetic="no",
                extra={},
            )


def _split_simple_headers(text: str) -> tuple[str, str, str]:
    """Best-effort subject/sender/body split for synthetic JSONL text."""
    subject = ""
    sender = ""
    body = text
    m = re.search(r"(?im)^subject:\s*(.+)$", text)
    if m:
        subject = m.group(1).strip()
    m = re.search(r"(?im)^from:\s*(.+)$", text)
    if m:
        sender = _extract_email_address(m.group(1))
    # Body usually starts after the first blank line following headers.
    m = re.search(r"\r?\n\r?\n", text)
    if m:
        body = text[m.end():]
    return subject, sender, body


def iter_tamarillo_jsonl(path: str) -> Iterator[RawRecord]:
    with open(path, encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("modality") != "email":
                continue
            text = (r.get("text") or "").strip()
            if not text:
                continue
            subject, sender, body = _split_simple_headers(text)
            stratum = r.get("stratum") or ""
            if "phish" in stratum or r.get("label") == 1:
                category = "phishing_long_context" if "long_context" in stratum else "phishing"
            else:
                category = "benign_long_context" if "long_context" in stratum else "benign_transactional"
            yield RawRecord(
                source="tamarillo_agent_phishing",
                source_file=os.path.basename(path),
                source_id=f"row{i}",
                subject=subject,
                sender=sender,
                date="",
                body=body or text,
                category=category,
                label=int(r.get("label") or 0),
                synthetic="yes",
                extra={
                    "language": r.get("language") or "",
                    "stratum": stratum,
                    "topic": r.get("topic") or "",
                    "generator": r.get("generator") or "",
                },
            )


def iter_codered_csv(path: str) -> Iterator[RawRecord]:
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for i, row in enumerate(csv.DictReader(f)):
            label = 1 if (row.get("label") or "").strip().lower() == "phishing" else 0
            subject = (row.get("subject") or "").strip()
            body = (row.get("body") or "").strip()
            sender = _extract_email_address(row.get("sender_address") or "")
            yield RawRecord(
                source="codered_synthetic_examples",
                source_file=os.path.basename(path),
                source_id=row.get("id") or f"row{i}",
                subject=subject,
                sender=sender,
                date="",
                body=body,
                category=(row.get("category") or "").strip(),
                label=label,
                synthetic="yes",
                extra={"difficulty": row.get("difficulty") or "", "red_flags": row.get("red_flags") or ""},
            )


PARSERS = {
    "nazario_csv": iter_nazario_csv,
    "validation_csv": iter_validation_csv,
    "spamassassin_tar": iter_spamassassin_tar,
    "lingspam_tar": iter_lingspam_tar,
    "tamarillo_jsonl": iter_tamarillo_jsonl,
    "codered_csv": iter_codered_csv,
}
