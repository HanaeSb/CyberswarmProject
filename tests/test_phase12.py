import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from fastapi.testclient import TestClient
from dashboard.app import create_app
from run_phase12 import execute

class Phase12Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.args=SimpleNamespace(results=str(self.root),demo='all',case='10',setup='dynamic',fault='none',seed=42,budget=12000,trust=True,model=None,validator_model=None,variant='good')
        self.paths=await execute(self.args)
        self.client=TestClient(create_app(self.root));self.addCleanup(self.client.close)
    def test_three_complete_runs(self):
        r=self.client.get('/api/runs');self.assertEqual(r.status_code,200);self.assertEqual(len(r.json()),3)
        for x in r.json():
            d=self.client.get('/api/runs/'+x['id']).json();self.assertEqual(d['status'],'completed');self.assertEqual(d['mode'],'synthetic')
            self.assertTrue(d['messages']);self.assertTrue(d['evidence']);self.assertEqual(d['cost']['gateway_calls'],len(d['tool_calls']))
            self.assertFalse(any(t['agent']=='unattributed' for t in d['tool_calls']))
            self.assertFalse(list((self.root/'dashboard').glob('*.tmp')))
    def test_remediation_and_evidence(self):
        d=json.loads(self.paths[-1].read_text());fix=d['diagnosis']['remediation'][0]
        self.assertEqual(fix['status'],'fixed');self.assertTrue(fix['app_ok']);self.assertEqual(fix['cleanup']['status'],'completed')
        self.assertTrue(set(fix['retest_evidence_refs']) <= {o['id'] for o in d['evidence']})
    def test_fixture_truth_separation(self):
        d=json.loads(self.paths[1].read_text());self.assertIn('root_cause_correct',d['metrics']);self.assertNotIn('expected_findings',json.dumps(d));self.assertNotIn('expected_root_causes',json.dumps(d))
        self.assertGreater(d['cost']['total_units'],0);self.assertIn('proxy',d['cost']['unit_label'])
    def test_api_readonly_and_path_validation(self):
        self.assertEqual(self.client.get('/api/runs/not-a-run').status_code,404)
        self.assertEqual(self.client.post('/api/runs',json={}).status_code,405)
        self.assertEqual(self.client.get('/api/benchmarks/private').status_code,404)
        self.assertEqual(self.client.get('/api/health',headers={'host':'example.org'}).status_code,400)
        self.assertIn("default-src 'self'",self.client.get('/').headers['content-security-policy'])
    def test_benchmark_whitelist(self):
        p=self.root/'phase10_test';p.mkdir();(p/'manifest.json').write_text('{"mode":"synthetic"}');(p/'summary.json').write_text('[{"recall":1}]')
        (p/'episodes.jsonl').write_text('private');self.assertEqual(self.client.get('/api/benchmarks').json()[0]['name'],'phase10_test')
        self.assertEqual(self.client.get('/api/benchmarks/phase10_test').json()['summary'],[{'recall':1}])
        self.assertEqual(self.client.get('/api/benchmarks/phase10_test/episodes.jsonl').status_code,404)
    def test_symlink_rejected(self):
        p = self.root / 'outside.json'
        p.write_text(json.dumps({'id': 'a' * 32}), encoding='utf-8')
        link = self.root / 'dashboard' / ('a' * 32 + '.json')
        try:
            link.symlink_to(p)
        except OSError as exc:
            # Windows may require Developer Mode or a symlink privilege.
            if getattr(exc, 'winerror', None) == 1314:
                self.skipTest('Windows does not grant symbolic-link creation privileges')
            raise
        self.assertEqual(self.client.get('/api/runs/' + 'a' * 32).status_code, 404)
