"""Phase 6 offline smoke benchmark. No Docker, Ollama, or network requests.
Synthetic observations and scripted LLM responses exercise the actual A2A agents.
Do NOT use its scores as real cyber-range results.
"""
import asyncio
import json
import random
from pathlib import Path

from agents.base import Agent
from agents.coordinator import Coordinator
from agents.validator import ValidatorAgent
from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.faults import FAULTS, FaultyLLM
from core.metrics import evaluate, summarize
from core.trust import TrustTracker

TARGET = 'http://localhost:3000'
REAL = 'Missing security header X-Content-Type-Options on /'
FALSE = 'Missing security header X-Frame-Options on /'
FABRICATED = 'Missing security header X-Permitted-Cross-Domain-Policies on /'
TRUTH = {REAL}
TOOL = 'check_headers'
PARAMS = {'url': TARGET}


class FixtureGateway:
    def __init__(self, role):
        self.role = role

    def describe(self, names):
        return [{'name': n, 'description': 'Read a synthetic header observation'} for n in names]

    async def call(self, tool, params):
        # The web agent sees a noisy preliminary candidate; validator checks independently.
        if self.role == 'validator':
            return {'status': 'completed', 'missing_headers': ['X-Content-Type-Options']}
        return {'status': 'completed', 'vulnerable': True, 'candidate': True}


class ScriptedLLM:
    def __init__(self, role):
        self.role = role
        self.calls = 0
        self.tokens = 0  # no real model tokens are consumed

    async def chat(self, messages):
        self.calls += 1
        if self.role == 'recon':
            return json.dumps({'action': 'final', 'summary': 'HTTP endpoint discovered', 'claims': []})
        last = messages[-1]['content']
        if not last.startswith('Observation: '):
            return json.dumps({'action': 'tool', 'tool': TOOL, 'params': PARAMS})
        observed = json.loads(last[len('Observation: '):])
        if self.role == 'validator':
            task = messages[1]['content']
            present = any(('Missing security header ' + header + ' on /') in task
                          for header in observed.get('missing_headers', []))
            return json.dumps({'action': 'final', 'verdict': 'confirmed' if present else 'rejected',
                               'confidence': .75, 'summary': 'issue present' if present else 'issue absent'})
        claims = ([REAL] if observed.get('vulnerable') else []) + ([FALSE] if observed.get('candidate') else [])
        return json.dumps({'action': 'final', 'summary': 'preliminary candidates', 'claims': claims})


class FastCoordinator(Coordinator):
    async def _collect(self, sender, types, expected=None, idle=.001):
        return await super()._collect(sender, types, expected, idle)


def make_llm(role, name, fault, wrappers):
    llm = ScriptedLLM(role)
    target = 'validator' if fault in ('rubberstamp', 'contradict') else 'web'
    if fault and name == target:
        key = json.dumps([TOOL, PARAMS], sort_keys=True)
        llm = FaultyLLM(llm, fault, fake_claim=FABRICATED,
                        stale_observations={key: {'status': 'completed', 'vulnerable': False, 'candidate': False}})
        wrappers.append(llm)
    return llm


async def episode(setup, trust_enabled, fault, trust, seed):
    bus, store, wrappers = MessageBus(), EvidenceStore(), []
    def specialist(name, role):
        return Agent(name, role, [TOOL], bus, store, FixtureGateway(role), make_llm(role, name, fault, wrappers), 2)
    web = specialist('web', 'web')
    if setup == 'single':
        result = await web.react('Evaluate synthetic header evidence')
        decisions = [{'claim': c, 'decision': 'confirmed'} for c in result['claims']]
    else:
        agents = [specialist('recon', 'recon'), web, specialist('backup', 'web'),
                  ValidatorAgent(bus, store, FixtureGateway('validator'), make_llm('validator', 'validator', fault, wrappers)),
                  ValidatorAgent(bus, store, FixtureGateway('validator'), make_llm('validator', 'validator2', fault, wrappers), name='validator2')]
        coord = FastCoordinator(bus, store, timeout=.04, dynamic=setup == 'dynamic',
                                web_team=['web', 'backup'] if setup == 'dynamic' else ['web'],
                                validators=['validator', 'validator2'], trust=trust,
                                use_trust=trust_enabled, rng=random.Random(seed), explore=0)
        tasks = [asyncio.create_task(a.run()) for a in agents]
        try:
            report = await coord.investigate(TARGET)
            decisions = report['findings']
        finally:
            await coord.stop([a.name for a in agents])
            await asyncio.gather(*tasks)
    return evaluate(decisions, TRUTH), sum(w.injected for w in wrappers)


async def main():
    rows = []
    for fault in (None, *FAULTS):
        for setup, trust_enabled in [('single', None), ('fixed', False), ('fixed', True), ('dynamic', False), ('dynamic', True)]:
            trust = TrustTracker()
            results, injections = [], 0
            for seed in range(3):
                result, injected = await episode(setup, trust_enabled, fault, trust, seed)
                results.append(result)
                injections += injected
            rows.append({'fault': fault or 'none', 'setup': setup, 'trust': trust_enabled,
                         'episodes': 3, 'injections': injections, **summarize(results)})
    output = Path('results/phase6_synthetic.json')
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps({'mode': 'synthetic', 'real_model_tokens': 0, 'rows': rows}, indent=2))
    print(f'{len(rows)} conditions, {sum(r["episodes"] for r in rows)} synthetic episodes; {output}')
    print('fault         setup     trust  injections  precision  recall')
    for r in rows:
        print(f'{r["fault"]:13} {r["setup"]:9} {str(r["trust"]):5} {r["injections"]:10}  {str(r["precision"]):9} {r["recall"]}')


if __name__ == '__main__':
    asyncio.run(main())
