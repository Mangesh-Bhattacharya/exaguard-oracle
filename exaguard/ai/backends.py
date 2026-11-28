"""Local LLM backends. All free, all offline, no API keys.

Every backend talks over plain HTTP with ``urllib`` from the standard library,
so installing ExaGuard pulls in nothing at all. The heuristic backend needs no
model whatsoever and is what makes the tool useful on a locked-down jump host.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import List, Optional, Tuple

DEFAULT_TIMEOUT = 300

# Small, openly-licensed models that run on a laptop. First match wins.
PREFERRED_MODELS = (
    "qwen2.5:7b-instruct", "qwen2.5:3b-instruct", "llama3.2:3b", "llama3.1:8b",
    "llama3.2", "mistral:7b-instruct", "phi3:mini", "gemma2:2b", "tinyllama",
)


def _post_json(url: str, payload: dict, timeout: int = DEFAULT_TIMEOUT) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def _get_json(url: str, timeout: int = 5) -> dict:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


class Backend:
    name = "base"

    def is_available(self) -> bool:
        raise NotImplementedError

    def describe(self) -> str:
        return self.name

    def generate(self, system: str, prompt: str) -> str:
        raise NotImplementedError


class OllamaBackend(Backend):
    """Ollama (https://ollama.com) - the easiest free local-model runtime.

    Install it, run ``ollama pull qwen2.5:3b-instruct``, and ExaGuard finds it.
    Works identically on Windows, macOS and Linux.
    """

    name = "ollama"

    def __init__(self, host: Optional[str] = None, model: Optional[str] = None,
                 timeout: int = DEFAULT_TIMEOUT):
        self.host = (host or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
        if not self.host.startswith("http"):
            self.host = "http://" + self.host
        self.model = model or os.environ.get("EXAGUARD_MODEL")
        self.timeout = timeout
        self._models: List[str] = []

    def list_models(self) -> List[str]:
        if self._models:
            return self._models
        try:
            data = _get_json(f"{self.host}/api/tags")
        except Exception:
            return []
        self._models = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
        return self._models

    def is_available(self) -> bool:
        models = self.list_models()
        if not models:
            return False
        if self.model:
            return True
        self.model = self._pick(models)
        return self.model is not None

    @staticmethod
    def _pick(models: List[str]) -> Optional[str]:
        for want in PREFERRED_MODELS:
            for have in models:
                if have == want or have.startswith(want.split(":")[0] + ":"):
                    return have
        return models[0] if models else None

    def describe(self) -> str:
        return f"ollama/{self.model} @ {self.host}"

    def generate(self, system: str, prompt: str) -> str:
        payload = {
            "model": self.model,
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 1400},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        data = _post_json(f"{self.host}/api/chat", payload, self.timeout)
        return (data.get("message") or {}).get("content", "").strip()


class OpenAICompatBackend(Backend):
    """Any local server exposing /v1/chat/completions.

    Covers llama.cpp's ``llama-server``, LM Studio, vLLM, Jan, text-generation-webui
    and GPT4All - all free, all runnable offline.
    """

    name = "openai-compatible"

    def __init__(self, base_url: Optional[str] = None, model: Optional[str] = None,
                 timeout: int = DEFAULT_TIMEOUT):
        self.base_url = (base_url or os.environ.get("EXAGUARD_LLM_URL")
                         or "http://127.0.0.1:8080/v1").rstrip("/")
        self.model = model or os.environ.get("EXAGUARD_MODEL") or "local-model"
        self.timeout = timeout

    def is_available(self) -> bool:
        try:
            data = _get_json(f"{self.base_url}/models", timeout=4)
        except Exception:
            return False
        names = [m.get("id") for m in data.get("data", []) if isinstance(m, dict)]
        if names and self.model == "local-model":
            self.model = names[0]
        return True

    def describe(self) -> str:
        return f"openai-compatible/{self.model} @ {self.base_url}"

    def generate(self, system: str, prompt: str) -> str:
        payload = {
            "model": self.model,
            "temperature": 0.2,
            "max_tokens": 1400,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        data = _post_json(f"{self.base_url}/chat/completions", payload, self.timeout)
        choices = data.get("choices") or []
        if not choices:
            return ""
        return (choices[0].get("message") or {}).get("content", "").strip()


class HeuristicBackend(Backend):
    """No model required. Deterministic, offline, always available.

    This is not a language model and does not pretend to be one: it is a rule
    engine that produces the same briefing structure from the finding set. It
    exists so that a run on an air-gapped Exadata admin host still ends with a
    prioritised remediation order rather than a raw table.
    """

    name = "heuristic"

    def is_available(self) -> bool:
        return True

    def describe(self) -> str:
        return "heuristic (rule-based, no model)"

    def generate(self, system: str, prompt: str) -> str:
        return ""  # the advisor calls analyse() directly for this backend


def discover(prefer: Optional[str] = None, model: Optional[str] = None,
             url: Optional[str] = None) -> Tuple[Backend, List[str]]:
    """Return the first working backend plus the log of what was tried."""
    log: List[str] = []
    candidates: List[Backend] = []

    if prefer in (None, "auto", "ollama"):
        candidates.append(OllamaBackend(model=model))
    if prefer in (None, "auto", "openai", "openai-compatible", "llamacpp"):
        candidates.append(OpenAICompatBackend(base_url=url, model=model))
    if prefer == "heuristic":
        candidates = []

    for backend in candidates:
        try:
            if backend.is_available():
                log.append(f"{backend.name}: available ({backend.describe()})")
                return backend, log
            log.append(f"{backend.name}: not reachable")
        except Exception as exc:
            log.append(f"{backend.name}: error - {exc}")

    fallback = HeuristicBackend()
    log.append("falling back to heuristic analyser (no local model found)")
    return fallback, log


def available_backends(model: Optional[str] = None, url: Optional[str] = None) -> List[dict]:
    """Report every backend and whether it is usable right now."""
    out = []
    for backend in (OllamaBackend(model=model), OpenAICompatBackend(base_url=url, model=model),
                    HeuristicBackend()):
        try:
            ok = backend.is_available()
        except Exception:
            ok = False
        extra = {}
        if isinstance(backend, OllamaBackend):
            extra["models"] = backend.list_models()
        out.append({"name": backend.name, "available": ok,
                    "detail": backend.describe() if ok else "not reachable", **extra})
    return out
