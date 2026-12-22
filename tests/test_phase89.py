import unittest
from core.scenarios import load_public, scenario_ids, score, ScenarioGateway
from run_phase8_demo import investigate
from run_phase9_demo import episode

class Phase8Tests(unittest.IsolatedAsyncioTestCase):
    async def test_all_ten_scenarios(self):
        ids=scenario_ids(42)
        self.assertEqual(len(set(ids)),10)
        self.assertEqual(ids,scenario_ids(42))
        for ident in ids:
            with self.subTest(ident=ident):
                public=load_public(ident)
                self.assertEqual(set(public),{'target','signals','checks'})
                result=await investigate(public)
                stats=score(ident,result['decisions'],result['root_causes'])
                self.assertEqual(stats['fp']+stats['fn'],0)
                self.assertTrue(stats['root_cause_correct'])
    async def test_truth_not_in_gateway(self):
        public=load_public('01');public['expected_findings']=['private']
        with self.assertRaises(ValueError): ScenarioGateway(public)
    async def test_no_truth_shortcut(self):
        public=load_public('01');public['checks']['search_input']['outcome']='negative'
        result=await investigate(public)
        self.assertEqual(result['decisions'][0]['decision'],'rejected')
        self.assertEqual(score('01',result['decisions'],result['root_causes'])['fn'],1)
    async def test_gateway_refuses_other_target(self):
        g=ScenarioGateway(load_public('01'))
        self.assertEqual((await g.call('observe_signals',{'url':'http://example.com'}))['status'],'refused')

class Phase9Tests(unittest.IsolatedAsyncioTestCase):
    async def test_success(self):
        r=await episode();self.assertEqual(r['fix']['status'],'fixed');self.assertTrue(r['fix']['retest_evidence_refs']);self.assertTrue(r['original_unchanged']);self.assertTrue(r['copy_removed'])
    async def test_regression(self):
        r=await episode(fix='disable_search');self.assertEqual(r['fix']['status'],'failed: the fix breaks the app')
    async def test_denial(self):
        r=await episode(approved=False);self.assertEqual(r['fix']['status'],'not applied: no approval');self.assertEqual(r['tool_calls'],[])
    async def test_still_vulnerable(self):
        r=await episode(failure='ineffective');self.assertEqual(r['fix']['status'],'failed: still vulnerable')
    async def test_timeout_not_success(self):
        r=await episode(failure='retest');self.assertEqual(r['fix']['retest'],'uncertain');self.assertNotEqual(r['fix']['status'],'fixed')
    async def test_failed_health_not_success(self):
        r=await episode(failure='health');self.assertEqual(r['fix']['status'],'unverified: health check inconclusive')
    async def test_wrong_target(self):
        r=await episode(target='http://localhost:8081');self.assertEqual(r['tool_calls'],[])
