import asyncio
import json
import os

import httpx


def _load_dotenv(path: str = ".env") -> None:
    """Read KEY=value lines from a .env file into the environment, without adding a
    dependency. Existing environment variables win (setdefault), so a value already
    exported is never overwritten. .env is git-ignored, so the key is not committed."""
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, value = line.partition("=")
                os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))
    except OSError:
        pass   # no .env file: fall back to the real environment


class GroqLLM:
    """Talks to Groq's OpenAI-compatible API. Same interface as OllamaLLM (chat,
    calls, tokens), so the agents cannot tell the difference. Groq serves open
    models (Llama, Qwen, gpt-oss, ...) very fast, which makes the repeated experiment
    runs practical; Ollama stays the offline default.

    Needs a free API key in the GROQ_API_KEY environment variable (get one at
    https://console.groq.com/keys). Nothing about the target or the user is sent,
    only the agent's prompt and the tool results, exactly as with Ollama."""

    URL = "https://api.groq.com/openai/v1/chat/completions"

    def __init__(self, model: str = "openai/gpt-oss-120b", api_key: str = None,
                 url: str = None):
        self.model = model
        self.url = url or self.URL
        if not api_key and not os.environ.get("GROQ_API_KEY"):
            _load_dotenv()   # pick up GROQ_API_KEY from a .env file if present
        self.api_key = api_key or os.environ.get("GROQ_API_KEY", "")
        self.calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0

    @property
    def tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    @staticmethod
    def _recover_from_error(r) -> str:
        """gpt-oss is trained for native function-calling, so it sometimes emits a
        tool call even though we define no tools; Groq rejects it (tool_use_failed)
        but echoes what the model produced in 'failed_generation'. That text IS the
        action we asked the agent for, so recover it instead of crashing. Returns the
        action as a JSON string, or None if there is nothing usable to salvage."""
        try:
            fg = r.json().get("error", {}).get("failed_generation", "")
            data = json.loads(fg) if fg else None
        except Exception:
            return None
        if isinstance(data, dict):
            args = data.get("arguments")
            # {"name": "...", "arguments": {the real action}} -> unwrap to the action
            return json.dumps(args if isinstance(args, dict) else data)
        return None

    async def chat(self, messages: list) -> str:
        if not self.api_key:
            raise RuntimeError(
                "GROQ_API_KEY is not set. Get a free key at "
                "https://console.groq.com/keys, then either put it in a .env file in "
                'the project root (GROQ_API_KEY=gsk_...) or export it, e.g. in '
                'PowerShell:  $env:GROQ_API_KEY = "gsk_..."')
        # Reasoning models (gpt-oss, etc.) fail Groq's strict json_object mode: they
        # spend the turn in the hidden "reasoning" channel and emit empty JSON, so
        # Groq's validator rejects it (json_validate_failed, failed_generation: "").
        # So we DON'T force response_format; we instruct JSON in the prompt and let
        # parse_json extract it, exactly as the agents already tolerate. Make sure at
        # least one message asks for JSON (the agent prompts don't always say it).
        msgs = messages
        if not any("json" in (m.get("content") or "").lower() for m in messages):
            msgs = messages + [{"role": "system",
                                "content": "Respond with a single valid JSON object and nothing else."}]
        payload = {
            "model": self.model,
            "messages": msgs,
            "temperature": 0.1,
            "stream": False,
        }
        headers = {"Authorization": f"Bearer {self.api_key}"}
        async with httpx.AsyncClient() as client:
            for attempt in range(5):   # free tier has per-minute limits: back off on 429
                r = await client.post(self.url, json=payload, headers=headers, timeout=120)
                if r.status_code == 429 and attempt < 4:
                    wait = float(r.headers.get("retry-after", 2 ** attempt))
                    await asyncio.sleep(min(wait, 30))
                    continue
                if not r.is_success:
                    recovered = self._recover_from_error(r)
                    if recovered is not None:  # salvage a mis-emitted tool call
                        self.calls += 1
                        return recovered
                    raise RuntimeError(f"Groq API {r.status_code}: {r.text[:400]}")
                break
            data = r.json()
        self.calls += 1
        usage = data.get("usage", {})
        self.prompt_tokens += usage.get("prompt_tokens", 0)
        self.completion_tokens += usage.get("completion_tokens", 0)
        # Reasoning models (e.g. gpt-oss) can return content:null with the answer in
        # a separate "reasoning" field; never hand None to the JSON parser upstream.
        choice = data["choices"][0]["message"]
        return choice.get("content") or choice.get("reasoning") or ""


class OllamaLLM:
    """Talks to a local Ollama server and counts tokens (for the budget metric)."""

    def __init__(self, model: str = "qwen2.5:7b",
                 url: str = "http://localhost:11434/api/chat"):
        self.model = model
        self.url = url
        self.calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0

    @property
    def tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    async def chat(self, messages: list) -> str:
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": "json",  # forces valid JSON output
            "options": {"temperature": 0.1},
        }
        async with httpx.AsyncClient() as client:
            r = await client.post(self.url, json=payload, timeout=300)
            r.raise_for_status()
            data = r.json()
        self.calls += 1
        self.prompt_tokens += data.get("prompt_eval_count", 0)
        self.completion_tokens += data.get("eval_count", 0)
        return data["message"]["content"]