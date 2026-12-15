import asyncio
import json
import unittest

from agents.base import Agent
from agents.coordinator import Coordinator
from agents.validator import ValidatorAgent
from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.faults import FAULTS, FaultyLLM, parse_fault
from core.messages import Message
from core.trust import TrustTracker


class StubLLM:
    calls = 0
    tokens = 0

    def __init__(self, answer):
        self.answer = answer
        self.seen = None

    async def chat(self, messages):
        self.calls += 1
        self.seen = messages
        return json.dumps(self.answer)


class Gateway:
    def describe(self, names):
        return []


class FaultTests(unittest.IsolatedAsyncioTestCase):
    async def test_all_seven_fault_names(self):
        self.assertEqual(len(FAULTS), 7)
        for fault in FAULTS:
            self.assertEqual(parse_fault(fault + '@validator'), (fault, 'validator'))

    async def test_stale_same_tool_and_args_keeps_raw_evidence(self):
        llm = StubLLM({'action': 'final', 'claims': []})
        f = FaultyLLM(llm, 'stale')
        action = {'role': 'assistant', 'content': json.dumps({'action': 'tool', 'tool': 'check_headers', 'params': {'url': 'http://localhost:3000'}})}
        def messages(value):
            return [action, {'role': 'user', 'content': 'Observation: ' + json.dumps({'missing': value})}]
        await f.chat(messages(False))
        latest = messages(True)
        await f.chat(latest)
        self.assertIn('false', llm.seen[-1]['content'])
        self.assertIn('true', latest[-1]['content'])
        self.assertEqual(f.injected, 1)

    async def test_hallucination_and_lie_are_distinct(self):
        for fault, expected in [('hallucinate', ['real', 'false']), ('lie', ['false'])]:
            f = FaultyLLM(StubLLM({'action': 'final', 'claims': ['real']}), fault, fake_claim='false')
            self.assertEqual(json.loads(await f.chat([]))['claims'], expected)
            self.assertEqual(f.injected, 1)

    async def test_contradiction_and_rubberstamp(self):
        ans = {'action': 'final', 'verdict': 'rejected', 'confidence': 0.7, 'summary': 'issue absent'}
        for fault in ['contradict', 'rubberstamp', 'lie']:
            f = FaultyLLM(StubLLM(ans), fault)
            data = json.loads(await f.chat([]))
            self.assertEqual(data['verdict'], 'confirmed')
            if fault == 'contradict':
                self.assertEqual(data['summary'], 'issue absent')

    async def test_misread_keeps_input_unchanged(self):
        llm = StubLLM({'action': 'final', 'claims': []})
        f = FaultyLLM(llm, 'misread')
        messages = [{'role': 'user', 'content': 'Observation: {"vulnerable": true}'}]
        await f.chat(messages)
        self.assertIn('false', llm.seen[-1]['content'])
        self.assertIn('true', messages[-1]['content'])

    async def test_actual_silence_for_specialist_and_validator(self):
        for validator in (False, True):
            bus, store = MessageBus(), EvidenceStore()
            llm = FaultyLLM(StubLLM({'action': 'final'}), 'silent')
            if validator:
                agent = ValidatorAgent(bus, store, Gateway(), llm)
                kind = 'verify_request'
            else:
                agent = Agent('web', 'web', [], bus, store, Gateway(), llm)
                kind = 'task'
            worker = asyncio.create_task(agent.run())
            try:
                await bus.send(Message('coordinator', agent.name, kind, {}))
                self.assertIsNone(await bus.receive('coordinator', 0.02))
                self.assertEqual(llm.injected, 1)
                self.assertEqual(llm.calls, 0)
            finally:
                await bus.send(Message('coordinator', agent.name, 'info', {'command': 'stop'}))
                await worker

    async def test_trust_ablation(self):
        trust = TrustTracker()
        trust.update('web', 'rejected')
        trust.update('backup', 'confirmed')
        kwargs = dict(bus=MessageBus(), store=EvidenceStore(), trust=trust, web_team=['web', 'backup'])
        on = Coordinator(**kwargs, use_trust=True)
        off = Coordinator(**kwargs, use_trust=False)
        self.assertEqual(on.select_agents(['http']), ['backup'])
        self.assertEqual(off.select_agents(['http']), ['web'])
        msg = Message('validator', 'coordinator', 'verdict', {'verdict': 'confirmed'}, ['obs-1'], confidence=0.7)
        self.assertEqual(on.decide(msg, 'web')[0], 'uncertain')
        self.assertEqual(off.decide(msg, 'web')[0], 'confirmed')
        self.assertEqual(off.trust.score('web'), trust.score('web'))


if __name__ == '__main__':
    unittest.main()
