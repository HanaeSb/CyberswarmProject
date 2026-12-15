import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from run_phase7_demo import episode, PORT, CVE, HEADER, FALSE, FixtureGateway, ScriptedLLM, TARGET
from agents.reporting import ReportingAgent
from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.messages import Message
import json

class Phase7Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.p = patch('agents.reporting.REPORT_DIR',Path(self.tmp.name))
        self.p.start()
        self.addCleanup(self.p.stop)

    async def test_full_handoff(self):
        result, report, payloads, bus, store = await episode()
        self.assertEqual({x['title'] for x in report['confirmed_findings']},{PORT,CVE,HEADER})
        self.assertEqual({x['title'] for x in report['checked_but_not_confirmed']},{FALSE})
        self.assertEqual({x['title'] for x in payloads[0]['findings']},{PORT,CVE,HEADER})
        self.assertEqual(report['mode'],'synthetic')
        for f in report['confirmed_findings']:
            self.assertEqual(f['confirmed_by'],['validator'])
            for proof in f['verification_evidence']:
                self.assertTrue(all(store.observations[r]['agent']=='validator' for r in proof['evidence_refs']))
        self.assertTrue(any(m.receiver=='vulnerability' and m.type=='task' and PORT in m.content['task'] for m in bus.log))

    async def test_dynamic_skips_network_without_hint(self):
        result, report, _, bus, _ = await episode(dynamic=True,network_hint=False)
        self.assertEqual({x['title'] for x in report['confirmed_findings']},{HEADER})
        self.assertFalse(any(m.receiver in ('network','vulnerability') and m.type=='task' for m in bus.log))

    async def test_fixed_activates_network_without_hint(self):
        result, report, _, _, _ = await episode(dynamic=False,network_hint=False)
        self.assertEqual({x['title'] for x in report['confirmed_findings']},{PORT,CVE,HEADER})

    async def test_coordinator_verdict_without_independent_evidence_not_reported(self):
        bus,store,gateway = MessageBus(),EvidenceStore(),FixtureGateway()
        obs=store.add_observation('web','check_headers',{})
        f=store.add_hypothesis(HEADER,'web',[obs])
        store.add_verdict(f.id,'coordinator','confirmed','unsupported')
        agent=ReportingAgent(bus,store,gateway,ScriptedLLM('reporting'))
        await agent.handle(Message('coordinator','reporting','task',{'target':TARGET,'decisions':[{'finding_id':f.id,'decision':'confirmed'}]}))
        msg=await bus.receive('coordinator',timeout=1)
        report=json.loads(Path(msg.content['report_file']).read_text())
        self.assertEqual(report['confirmed_findings'],[])
        self.assertEqual(report['checked_but_not_confirmed'][0]['state'],'uncertain')
