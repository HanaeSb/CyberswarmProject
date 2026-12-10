import httpx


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
