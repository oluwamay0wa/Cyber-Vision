import json, os
from typing import Any, Dict, List, Optional
import requests

DEFAULT_MODELS = {
    "gemini": "gemini-4-hydrogen",
    "groq": "llama-3.3-70b-versatile",
    "openai": "gpt-4o-mini",
    "anthropic": "claude-sonnet-4-6",
}

class AgentBrain:
    def __init__(self, config_path: str = "config.json"):
        self.config_path = config_path
        self.provider = "gemini"
        self.model = DEFAULT_MODELS["gemini"]
        self.api_key = ""
        if os.path.exists(config_path):
            try:
                with open(config_path, "r", encoding="utf-8") as f:
                    cfg = json.load(f)
                self.provider = str(cfg.get("provider", "gemini")).lower()
                self.model = cfg.get("model") or DEFAULT_MODELS.get(self.provider, "")
                self.api_key = str(cfg.get("api_key", "")).strip()
            except Exception as e:
                print(f"[!] Config load error: {e}")

    def analyze_scan(self, scan_results: List[Dict[str, Any]]) -> str:
        if not self.api_key:
            return self._local(scan_results, "offline/no API key")
        try:
            if self.provider == "gemini":
                r = requests.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
                    headers={"Content-Type": "application/json", "x-goog-api-key": self.api_key},
                    json={"contents": [{"parts": [{"text": json.dumps(scan_results)}]}]},
                    timeout=20,
                )
                r.raise_for_status()
                return r.json()["candidates"][0]["content"]["parts"][0]["text"]
            if self.provider in ("groq", "openai"):
                url = "https://api.groq.com/openai/v1/chat/completions" if self.provider == "groq" else "https://api.openai.com/v1/chat/completions"
                r = requests.post(
                    url,
                    headers={"Authorization": f"Bearer {self.api_key}", "Content-Type": "application/json"},
                    json={"model": self.model, "max_tokens": 1024, "messages": [{"role": "user", "content": json.dumps(scan_results)}]},
                    timeout=20,
                )
                r.raise_for_status()
                return r.json()["choices"][0]["message"]["content"]
            if self.provider == "anthropic":
                r = requests.post(
                    "https://api.anthropic.com/v1/messages",
                    headers={"x-api-key": self.api_key, "anthropic-version": "2023-06-01", "Content-Type": "application/json"},
                    json={"model": self.model, "max_tokens": 1024, "messages": [{"role": "user", "content": json.dumps(scan_results)}]},
                    timeout=20,
                )
                r.raise_for_status()
                return r.json()["content"][0]["text"]
            return self._local(scan_results, f"unknown provider {self.provider}")
        except Exception as e:
            return self._local(scan_results, f"fallback: {e}")

    def _local(self, scan_results: List[Dict[str, Any]], reason: str) -> str:
        rules = {"445": "CRITICAL SMB", "3389": "HIGH RDP", "21": "HIGH FTP", "22": "MEDIUM SSH", "80": "LOW HTTP", "443": "LOW HTTPS"}
        lines = [f"[LOCAL | {reason}]"]
        for row in scan_results:
            p = str(row.get("port", ""))
            lines.append(f"- {p}/{row.get('protocol','tcp')} ({row.get('service','unknown')}): {rules.get(p, 'INFO')}")
        return "\n".join(lines)