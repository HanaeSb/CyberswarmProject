import unittest
from core.evaluation import investigate,evaluate_case,aggregate
from core.scenarios import load_public
from core.trust import TrustTracker
from core.model_profiles import Budget,BudgetedModel

class Phase10Tests(unittest.IsolatedAsyncioTestCase):
    async def test_clean_cases(self):
        for setup in ('single','fixed','dynamic'):
            for cid in ('01','07','08','09','10'):
                public=load_public(cid);r=await investigate(public,setup,True,'none',TrustTracker(),42,12000)
                e=evaluate_case(cid,public,r)
                self.assertEqual(e['fp']+e['fn'],0,(setup,cid,r));self.assertTrue(e['root_cause_correct'])
                self.assertEqual(e['verified_count'],0 if setup=='single' else e['confirmed_count'])
                self.assertLessEqual(r['total_units'],12000)
    async def test_faults(self):
        for fault in ('hallucinate','silent','misread','stale','lie','contradict','rubberstamp'):
            r=await investigate(load_public('07'),'fixed',False,fault,TrustTracker(),42,12000)
            self.assertGreater(r['fault_injections'],0,fault)
    async def test_tiny_budget(self):
        r=await investigate(load_public('01'),'dynamic',True,'none',TrustTracker(),42,1)
        self.assertGreater(r['budget_denied'],0);self.assertLessEqual(r['total_units'],1);self.assertFalse(r['decisions'])
    def test_duplicate_scoring(self):
        d={'claim':'search_input','decision':'confirmed','independently_verified':True}
        r=evaluate_case('01',load_public('01'),{'decisions':[d,d],'root_causes':['query construction']})
        self.assertEqual(r['tp'],1);self.assertEqual(r['verified_count'],1)
    def test_unknown_fp(self):
        r=evaluate_case('08',load_public('08'),{'decisions':[{'claim':'invented','decision':'confirmed','independently_verified':False}],'root_causes':[]})
        self.assertEqual(r['fp'],1);self.assertEqual(r['known_fp'],0);self.assertEqual(r['out_of_universe_fp'],1)
    def test_invalid_budget_exclusion(self):
        r=aggregate([{'budget_overrun':True,'tp':99}]);self.assertEqual(r['valid_episodes'],0);self.assertIsNone(r['recall'])

class Phase11Tests(unittest.IsolatedAsyncioTestCase):
    async def test_model_adapter_budget(self):
        b=Budget(1,'synthetic');m=BudgetedModel('scripted',b)
        self.assertIn('Budget exhausted',await m.chat([{'role':'user','content':'hello'}]));self.assertEqual(b.calls,0)
    async def test_ollama_accounting_mock(self):
        from unittest.mock import patch,AsyncMock,MagicMock
        b=Budget(1000,'ollama'); m=BudgetedModel('local-model',b,42)
        response=MagicMock();response.json.return_value={'prompt_eval_count':100,'eval_count':20,'message':{'content':'{"action":"final"}'}}
        with patch('core.model_profiles.httpx.AsyncClient') as c:
            client=c.return_value.__aenter__.return_value;client.post=AsyncMock(return_value=response)
            await m.chat([{'role':'user','content':'hi'}]);payload=client.post.call_args.kwargs['json']
            self.assertEqual(payload['model'],'local-model');self.assertEqual(payload['options']['seed'],42)
        self.assertEqual(b.used,120);self.assertEqual(m.tokens,120)
