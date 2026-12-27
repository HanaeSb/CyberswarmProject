"""Local model adapter and shared investigation budget; no automatic model downloads."""
import json
import os
import re
from dataclasses import dataclass
import httpx

@dataclass
class Budget:
    limit: int
    mode: str
    prompt: int = 0
    completion: int = 0
    calls: int = 0
    denied: int = 0
    overshoot: bool = False
    @property
    def used(self): return self.prompt + self.completion
    @property
    def remaining(self): return max(0, self.limit-self.used)
    def record(self, prompt, completion):
        self.calls += 1
        self.prompt += prompt
        self.completion += completion
        self.overshoot |= self.used > self.limit


def estimate(text):
    return len(re.findall(r'\w+|[^\w\s]', text))


def ollama_url():
    return os.environ.get('OLLAMA_BASE_URL','http://127.0.0.1:11434').rstrip('/')


class BudgetedModel:
    def __init__(self, model, budget, seed=42, scripted=None):
        self.model, self.budget, self.seed, self.scripted = model, budget, seed, scripted
        self.calls = self.tokens = 0
    async def chat(self, messages):
        b = self.budget
        fallback = '{"action":"final","claims":[],"verdict":"uncertain","confidence":0,"summary":"Budget exhausted"}'
        p = estimate(json.dumps(messages))
        if b.remaining <= p + 32:
            b.denied += 1
            return fallback
        if self.scripted is not None:
            raw = await self.scripted.chat(messages)
            c = estimate(raw)
            if p+c > b.remaining:
                b.denied += 1
                return fallback
        else:
            # Ollama does not expose an exact preflight tokenizer via chat. Reserve
            # estimated prompt tokens and cap generation; flag measured overruns.
            async with httpx.AsyncClient(timeout=300) as client:
                r = await client.post(ollama_url()+'/api/chat', json={
                    'model':self.model,'messages':messages,'format':'json','stream':False,
                    'keep_alive':0,'options':{'temperature':0,'seed':self.seed+self.calls,
                    'num_ctx':4096,'num_predict':min(256,b.remaining-p)}})
                r.raise_for_status(); data=r.json()
            p,c = data['prompt_eval_count'],data['eval_count']
            raw=data['message']['content']
        b.record(p,c); self.calls+=1; self.tokens+=p+c
        return fallback if b.overshoot else raw


async def installed_models():
    async with httpx.AsyncClient(timeout=10) as client:
        r=await client.get(ollama_url()+'/api/tags');r.raise_for_status()
    return {m['name']:m.get('digest') for m in r.json()['models']}
