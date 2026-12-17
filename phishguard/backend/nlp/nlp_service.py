"""
PhishGuard — NLP Service (Multilingual Edition)
Routes text to the correct model based on detected language:
  - English  → fine-tuned local DistilBERT
  - Other    → XLM-RoBERTa zero-shot classification (100 languages)
"""
import os
import logging
import threading

NLP_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(NLP_DIR, "models")

logger = logging.getLogger(__name__)


# ─── Language Detection ───────────────────────────────────────────────────────

try:
    from langdetect import DetectorFactory, detect_langs
    DetectorFactory.seed(0)  # deterministic language detection (OCI26)
except Exception:  # pragma: no cover - langdetect is a hard dep in prod
    DetectorFactory = None
    detect_langs = None

_LANG_CONFIDENCE_MIN = 0.50


def detect_language_detailed(text: str) -> dict:
    """Deterministic language detection with an explicit confidence signal.

    Returns {code, confidence, reliable}. `reliable` is False when detection
    fails, the text is empty/degenerate, or the top language probability is
    below _LANG_CONFIDENCE_MIN — callers must not silently treat uncertain
    text as English.
    """
    if not text or not text.strip():
        return {"code": "unknown", "confidence": 0.0, "reliable": False}
    if detect_langs is None:
        return {"code": "unknown", "confidence": 0.0, "reliable": False}
    try:
        probs = detect_langs(text[:4000])
        if not probs:
            return {"code": "unknown", "confidence": 0.0, "reliable": False}
        top = probs[0]
        code = getattr(top, "lang", "unknown")
        conf = float(getattr(top, "prob", 0.0) or 0.0)
        return {"code": code, "confidence": round(conf, 4),
                "reliable": conf >= _LANG_CONFIDENCE_MIN}
    except Exception:
        return {"code": "unknown", "confidence": 0.0, "reliable": False}


def detect_language(text: str) -> str:
    """Detect ISO 639-1 language code of the given text. Falls back to 'en'."""
    info = detect_language_detailed(text)
    return info["code"] if info["code"] != "unknown" else "en"


# ─── Multilingual Zero-Shot Service ──────────────────────────────────────────

class MultilingualNLPService:
    """Zero-shot phishing classifier using XLM-RoBERTa — works for 100+ languages."""
    _instance = None
    _pipeline = None
    _load_lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def _load(self):
        if self._pipeline is not None:
            return
        # OCI14 — serialize first-load across inference worker threads.
        with self._load_lock:
            if self._pipeline is not None:
                return
            self._load_unlocked()

    def _load_unlocked(self):
        try:
            from transformers import pipeline
            logger.info("[PhishGuard NLP] Loading XLM-RoBERTa zero-shot pipeline...")
            # Pinned immutable revision (OCI13): unpinned `main` allowed silent
            # model substitution on first download. sha = repo commit
            # b227ee8435ceadfa86dc1368a34254e2838bf242 (verified 2026-10-16,
            # MIT licence). Bump deliberately, never implicitly.
            self._pipeline = pipeline(
                "zero-shot-classification",
                model="joeddav/xlm-roberta-large-xnli",
                revision="b227ee8435ceadfa86dc1368a34254e2838bf242",
                device=-1,   # CPU
            )
            logger.info("[PhishGuard NLP] XLM-RoBERTa loaded.")
        except Exception as e:
            logger.error(f"[PhishGuard NLP] Failed to load multilingual model: {e}")
            self._pipeline = None

    def analyze(self, text: str, lang_code: str) -> dict:
        self._load()

        candidate_labels = ["phishing scam", "legitimate message"]

        if self._pipeline is None:
            # Fallback: keyword-only scoring
            return self._keyword_fallback(text, lang_code)

        try:
            result = self._pipeline(
                text[:512],
                candidate_labels=candidate_labels,
                hypothesis_template="This message is {}.",
            )
            # OCI24/OCI26 fix: HF zero-shot returns labels sorted by score, so
            # scores[0] is NOT necessarily the phishing label. Look up the
            # "phishing scam" candidate explicitly.
            score_map = dict(zip(result.get("labels", []), result.get("scores", [])))
            phishing_prob = float(score_map.get("phishing scam", 0.0))
        except Exception as e:
            logger.warning(f"[PhishGuard NLP] Multilingual inference failed: {e}")
            return self._keyword_fallback(text, lang_code)

        from nlp.multilingual_keywords import extract_keywords_multilingual
        keywords = extract_keywords_multilingual(text, lang_code)

        if phishing_prob >= 0.70:
            risk = "phishing"
        elif phishing_prob >= 0.40:
            risk = "suspicious"
        else:
            risk = "safe"

        return {
            "nlp_score": round(phishing_prob, 4),
            "nlp_risk_level": risk,
            "detected_language": lang_code,
            "suspicious_keywords": keywords,
            "model": "xlm-roberta-zero-shot",
        }

    def _keyword_fallback(self, text: str, lang_code: str) -> dict:
        """Pure keyword scoring when models unavailable."""
        from nlp.multilingual_keywords import extract_keywords_multilingual
        keywords = extract_keywords_multilingual(text, lang_code)
        score = min(len(keywords) * 0.15, 1.0)
        risk = "phishing" if score >= 0.70 else ("suspicious" if score >= 0.30 else "safe")
        return {
            "nlp_score": round(score, 4),
            "nlp_risk_level": risk,
            "detected_language": lang_code,
            "suspicious_keywords": keywords,
            "model": "keyword-fallback",
        }

    def is_available(self) -> bool:
        try:
            from transformers import pipeline as _  # noqa
            return True
        except ImportError:
            return False


# ─── English DistilBERT Service ───────────────────────────────────────────────

class NLPService:
    _instance = None
    _model = None
    _tokenizer = None
    _load_lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def _load_model(self):
        if self._model is not None and self._tokenizer is not None:
            return
        # OCI14 — serialize first-load across inference worker threads.
        with self._load_lock:
            if self._model is not None and self._tokenizer is not None:
                return
            self._load_model_unlocked()

    def _load_model_unlocked(self):
        if not os.path.exists(MODEL_DIR):
            raise FileNotFoundError(
                f"NLP model not found at {MODEL_DIR}. Run train_nlp.py first."
            )
        import torch
        from transformers import DistilBertTokenizer, DistilBertForSequenceClassification
        logger.info(f"[PhishGuard NLP] Loading DistilBERT from {MODEL_DIR}")
        self._tokenizer = DistilBertTokenizer.from_pretrained(MODEL_DIR)
        self._model = DistilBertForSequenceClassification.from_pretrained(MODEL_DIR)
        self._model.eval()
        logger.info("[PhishGuard NLP] DistilBERT loaded.")

    def analyze_text(self, text: str) -> dict:
        import torch
        self._load_model()
        inputs = self._tokenizer(
            text, return_tensors="pt", truncation=True, padding=True, max_length=512
        )
        with torch.no_grad():
            outputs = self._model(**inputs)
            probs = torch.nn.functional.softmax(outputs.logits, dim=-1)
        phishing_prob = probs[0][1].item()

        if phishing_prob >= 0.7:
            risk = "phishing"
        elif phishing_prob >= 0.4:
            risk = "suspicious"
        else:
            risk = "safe"

        # OCI26 — token attribution is opt-in (NLP_SHAP_ENABLED=1). It is
        # expensive on CPU and must never emit synthetic/placeholder features;
        # on any failure we return [] and let fusion treat text evidence as
        # score-only.
        shap_features = []
        if os.environ.get("NLP_SHAP_ENABLED", "0") == "1":
            try:
                import shap

                def f(x):
                    inps = self._tokenizer(list(x), return_tensors="pt", truncation=True, padding=True, max_length=512)
                    with torch.no_grad():
                        outs = self._model(**inps)
                        return torch.nn.functional.softmax(outs.logits, dim=-1).numpy()

                explainer = shap.Explainer(f, self._tokenizer)
                shap_values = explainer([text])
                token_shap_pairs = []
                for token, val in zip(shap_values.data[0], shap_values.values[0][:, 1]):
                    if val > 0 and token.strip() not in ['', '[CLS]', '[SEP]']:
                        token_shap_pairs.append({
                            "feature": token.strip(),
                            "shap_value": round(float(val), 4)
                        })
                shap_features = sorted(token_shap_pairs, key=lambda x: x["shap_value"], reverse=True)[:3]
            except Exception as e:
                logger.debug(f"[PhishGuard NLP] SHAP unavailable: {e}")
                shap_features = []

        return {
            "nlp_score": round(phishing_prob, 4),
            "nlp_risk_level": risk,
            "detected_language": "en",
            "shap_features": shap_features,
            "model": "distilbert-english",
        }

    def is_available(self) -> bool:
        return os.path.exists(MODEL_DIR)


# ─── Module-Level Singletons ─────────────────────────────────────────────────

_en_service = NLPService()
_ml_service = MultilingualNLPService()


def analyze_text_with_nlp(text: str) -> dict:
    """
    Analyze text for phishing intent.
    Routes deterministically:
      - reliable English  -> fine-tuned local DistilBERT
      - other/uncertain   -> XLM-RoBERTa zero-shot (100 languages)
    Uncertain language detection is surfaced via language_reliable=False and
    routed to the multilingual engine rather than silently treated as English.
    """
    info = detect_language_detailed(text)
    lang = info["code"] if info["code"] != "unknown" else "en"
    logger.info(f"[PhishGuard NLP] language={lang} conf={info['confidence']} reliable={info['reliable']}")

    result = None
    route = "xlmr_multilingual"
    from infra_module.remote_inference import engine_call, engine_configured
    en_available = (_en_service.is_available()
                    or engine_configured("NLP_DISTILBERT"))
    if info["reliable"] and lang == "en" and en_available:
        try:
            result = engine_call(
                "NLP_DISTILBERT", {"text": text},
                lambda: _en_service.analyze_text(text))
            route = "distilbert_en"
        except Exception as e:
            logger.warning(f"[PhishGuard NLP] English model failed ({e}), falling back to multilingual.")
            result = None

    if result is None:
        result = engine_call(
            "NLP_XLMR", {"text": text, "lang": lang},
            lambda: _ml_service.analyze(text, lang))
        if route == "distilbert_en":
            route = "xlmr_fallback_after_en_error"
        elif not info["reliable"]:
            route = "xlmr_uncertain_language"

    # Attach deterministic language-routing provenance without breaking the
    # existing response contract (nlp_score/nlp_risk_level/detected_language).
    result.setdefault("detected_language", lang)
    result["language"] = lang
    result["language_confidence"] = info["confidence"]
    result["language_reliable"] = info["reliable"]
    result["language_route"] = route
    return result


def is_nlp_available() -> bool:
    from infra_module.remote_inference import engine_configured
    return (_en_service.is_available() or _ml_service.is_available()
            or engine_configured("NLP_DISTILBERT")
            or engine_configured("NLP_XLMR"))
