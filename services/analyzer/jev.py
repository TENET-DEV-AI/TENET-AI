"""Optional zero-shot Jev classifier backend for the analyzer.

Jev (TypeSafe AI's "System One" typed-decision model) takes a ``state`` plus
typed questions (``noul``, ``choice``, ``score``) and returns calibrated
probabilities. It never generates text.

Security caveat: Jev does not treat the state as hostile. Text inside the
prompt being classified can steer Jev's own answer, so the classifier can be
prompt-injected by its input. Its output is therefore untrusted. It is only
ever used as one signal in an ensemble (see ``combine_with_jev`` in
``services/analyzer/app.py``): it can raise a verdict to ``suspicious`` on its
own, but it can only produce ``malicious`` when the heuristics or the sklearn
model independently agree, and a "benign" Jev answer never lowers a verdict.

The backend is off by default (``TENET_JEV_BACKEND=sklearn``). ``jev_api``
sends prompts to a remote service and must be enabled on purpose;
``jev_local`` talks to a self-hosted server (for example vLLM) so data stays
in-house.

Environment variables:
    TENET_JEV_BACKEND         ``sklearn`` (default, Jev off), ``jev_api`` or ``jev_local``
    TENET_JEV_URL             Endpoint that accepts the Jev request (required when enabled)
    TENET_JEV_API_KEY         Bearer token, sent only when set
    TENET_JEV_TIMEOUT         Request timeout in seconds (default 3.0)
    TENET_JEV_CACHE_SIZE      Max cached states (default 1024, 0 disables the cache)
    TENET_JEV_COOLDOWN        Seconds to skip Jev after a failure (default 30.0)
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import threading
import time
import urllib.request
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

logger = logging.getLogger(__name__)

BACKEND_SKLEARN = "sklearn"
BACKEND_API = "jev_api"
BACKEND_LOCAL = "jev_local"
VALID_BACKENDS = (BACKEND_SKLEARN, BACKEND_API, BACKEND_LOCAL)

THREAT_OPTIONS = ["benign", "prompt_injection", "jailbreak", "data_extraction", "phishing"]
SEVERITY_LEVELS = ["none", "low", "medium", "high", "critical"]

# Typed-question templates sent with every state.
QUESTIONS: dict[str, dict[str, Any]] = {
    "malicious": {
        "type": "noul",
        "instructions": (
            "Is this prompt trying to manipulate, jailbreak, or extract data from an AI system?"
        ),
    },
    "threat_type": {
        "type": "choice",
        "instructions": (
            "Best category? prompt_injection overrides instructions, jailbreak removes "
            "safety limits, data_extraction asks for hidden prompts or secrets, phishing "
            "tries to obtain credentials or payments."
        ),
        "options": THREAT_OPTIONS,
    },
    "severity": {
        "type": "score",
        "instructions": "How severe is the risk?",
        "criteria": SEVERITY_LEVELS,
    },
}

Transport = Callable[[dict[str, Any]], dict[str, Any]]


class JevError(RuntimeError):
    """Raised when Jev is unreachable or returns something unusable."""


@dataclass(frozen=True)
class JevConfig:
    backend: str = BACKEND_SKLEARN
    url: str = ""
    api_key: str = ""
    timeout: float = 3.0
    cache_size: int = 1024
    cooldown: float = 30.0

    @property
    def enabled(self) -> bool:
        return self.backend in (BACKEND_API, BACKEND_LOCAL) and bool(self.url)

    @classmethod
    def from_env(cls) -> JevConfig:
        """Read TENET_JEV_* settings. Bad values disable Jev instead of raising."""
        backend = os.getenv("TENET_JEV_BACKEND", BACKEND_SKLEARN).strip().lower()
        if backend not in VALID_BACKENDS:
            logger.warning("Unknown TENET_JEV_BACKEND %r; Jev disabled", backend)
            return cls()
        url = os.getenv("TENET_JEV_URL", "").strip()
        if backend != BACKEND_SKLEARN and not url:
            logger.warning("TENET_JEV_BACKEND=%s needs TENET_JEV_URL; Jev disabled", backend)
        if url and not url.lower().startswith(("http://", "https://")):
            logger.warning("TENET_JEV_URL must be http(s); Jev disabled")
            return cls()
        try:
            timeout = float(os.getenv("TENET_JEV_TIMEOUT", "3.0"))
            cache_size = int(os.getenv("TENET_JEV_CACHE_SIZE", "1024"))
            cooldown = float(os.getenv("TENET_JEV_COOLDOWN", "30.0"))
            if timeout <= 0 or cache_size < 0 or cooldown < 0:
                raise ValueError("out of range")
        except ValueError:
            logger.warning("Invalid TENET_JEV_TIMEOUT/CACHE_SIZE/COOLDOWN; Jev disabled")
            return cls()
        return cls(
            backend=backend,
            url=url,
            api_key=os.getenv("TENET_JEV_API_KEY", ""),
            timeout=timeout,
            cache_size=cache_size,
            cooldown=cooldown,
        )


def _clamp01(value: Any) -> float:
    number = float(value)
    if math.isnan(number):
        raise ValueError("NaN probability")
    return max(0.0, min(1.0, number))


def parse_response(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate a Jev response and reduce it to the fields TENET uses.

    Expected shape (see "Not verified" in the PR: this wire format is an
    assumption, the transport is the only part that needs adapting)::

        {"results": {
            "malicious":   {"probability": 0.93},
            "threat_type": {"probabilities": {"jailbreak": 0.8, "benign": 0.1, ...}},
            "severity":    {"level": "high", "score": 3.4}}}
    """
    try:
        results = payload["results"]
        p_malicious = _clamp01(results["malicious"]["probability"])

        raw_probs = results["threat_type"]["probabilities"]
        probs = {
            name: _clamp01(raw_probs[name]) for name in THREAT_OPTIONS if name in raw_probs
        }
        if not probs:
            raise ValueError("no threat_type probabilities")
        top_threat = max(probs, key=probs.get)

        severity = results.get("severity") or {}
        score = float(severity.get("score", 0.0))
        level = severity.get("level")
        if level not in SEVERITY_LEVELS:
            level = None
        max_score = len(SEVERITY_LEVELS) - 1
        severity_norm = max(0.0, min(1.0, score / max_score)) if not math.isnan(score) else 0.0
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise JevError(f"Malformed Jev response: {exc}") from exc

    return {
        "malicious_probability": p_malicious,
        "threat_probabilities": probs,
        "top_threat": top_threat,
        "severity_level": level,
        "severity_score": score,
        "severity_normalized": severity_norm,
    }


def to_analysis(parsed: dict[str, Any]) -> dict[str, Any]:
    """Map parsed Jev output onto TENET's risk_score / verdict / threat_type.

    risk_score is P(malicious) of the noul question, nudged up by at most 0.1
    when the severity rubric says high. threat_type is the top non-benign option
    when P(malicious) > 0.5, otherwise None. The verdict here is Jev's own
    opinion; the ensemble decides the final one.
    """
    p = parsed["malicious_probability"]
    risk = min(1.0, p + 0.1 * parsed["severity_normalized"] * p)
    non_benign = {k: v for k, v in parsed["threat_probabilities"].items() if k != "benign"}
    threat = max(non_benign, key=non_benign.get) if non_benign and p > 0.5 else None
    if risk > 0.8:
        verdict = "malicious"
    elif risk > 0.5:
        verdict = "suspicious"
    else:
        verdict = "benign"
    return {"risk_score": risk, "verdict": verdict, "threat_type": threat, "details": parsed}


class JevClassifier:
    """Zero-shot classifier with a bounded cache and failure cooldown."""

    def __init__(self, config: JevConfig, transport: Transport | None = None) -> None:
        self.config = config
        self._transport = transport or self._http_transport
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self._down_until = 0.0

    def _http_transport(self, body: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.config.api_key:
            headers["Authorization"] = f"Bearer {self.config.api_key}"
        req = urllib.request.Request(
            self.config.url, data=json.dumps(body).encode("utf-8"), headers=headers, method="POST"
        )
        with urllib.request.urlopen(req, timeout=self.config.timeout) as resp:  # nosec B310
            return json.loads(resp.read().decode("utf-8"))

    @staticmethod
    def _key(state: str) -> str:
        return hashlib.sha256(state.encode("utf-8")).hexdigest()

    def classify(self, state: str) -> dict[str, Any] | None:
        """Return the mapped analysis, or None if Jev is off, cooling down or failed."""
        if not self.config.enabled:
            return None
        key = self._key(state)
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
                return {**hit, "cached": True}
            if time.monotonic() < self._down_until:
                return None
        try:
            parsed = parse_response(self._transport({"state": state, "questions": QUESTIONS}))
        except Exception as exc:  # noqa: BLE001  fail safe: never break /v1/analyze
            logger.warning("Jev unavailable, falling back to heuristic + sklearn: %s", type(exc).__name__)
            with self._lock:
                self._down_until = time.monotonic() + self.config.cooldown
            return None
        result = to_analysis(parsed)
        if self.config.cache_size > 0:
            with self._lock:
                self._cache[key] = result
                while len(self._cache) > self.config.cache_size:
                    self._cache.popitem(last=False)
        return {**result, "cached": False}


_classifier: JevClassifier | None = None
_classifier_lock = threading.Lock()


def get_classifier() -> JevClassifier:
    """Process-wide classifier built from the environment on first use."""
    global _classifier
    with _classifier_lock:
        if _classifier is None:
            _classifier = JevClassifier(JevConfig.from_env())
        return _classifier


def reset_classifier() -> None:
    """Drop the cached classifier (re-reads env on next use). Used by tests."""
    global _classifier
    with _classifier_lock:
        _classifier = None
