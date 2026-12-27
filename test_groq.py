import os, time, httpx
if os.path.exists(".env"):
    for line in open(".env", encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1); os.environ.setdefault(k.strip(), v.strip())
key = os.environ.get("GROQ_API_KEY", "")

payload = {"model": "openai/gpt-oss-120b",
           "messages": [{"role": "user", "content": "Return a JSON object like {\"answer\": \"ok\"}."}],
           "temperature": 0.1,
           "response_format": {"type": "json_object"},
           "stream": False}
t = time.perf_counter()
try:
    r = httpx.post("https://api.groq.com/openai/v1/chat/completions",
                   json=payload, headers={"Authorization": f"Bearer {key}"}, timeout=60)
    print(f"status {r.status_code} in {time.perf_counter()-t:.1f}s")
    print(r.text[:800])
except Exception as e:
    print(f"FAILED after {time.perf_counter()-t:.1f}s: {type(e).__name__}: {e}")