"""Phase 8: offline fixture controller, not a live scanner. Truth stays in the evaluator."""
import json
import random
from pathlib import Path
from copy import deepcopy

ROOT = Path(__file__).resolve().parent.parent / 'scenarios'


def scenario_ids(seed=42, root=ROOT):
    ids = sorted(p.stem for p in (Path(root)/'public').glob('*.json'))
    random.Random(seed).shuffle(ids)
    return ids


def load_public(case_id, root=ROOT):
    if case_id not in {f'{i:02}' for i in range(1, 11)}:
        raise ValueError('unknown fixture ID')
    return json.loads((Path(root)/'public'/f'{case_id}.json').read_text())


def score(case_id, decisions, causes, root=ROOT):
    """Evaluator only. Called after the agents have finished; never pass truth to a gateway."""
    truth = json.loads((Path(root)/'private'/f'{case_id}.json').read_text())
    expected = set(truth['expected_findings'])
    confirmed = {d['claim'] for d in decisions if d['decision']=='confirmed'}
    expected_causes, actual_causes = set(truth['expected_root_causes']), set(causes)
    return {'case_id':case_id,'type':truth['type'],'app':truth['app'],
            'tp':len(confirmed & expected),'fp':len(confirmed-expected), 'fn':len(expected-confirmed),
            'root_cause_correct':actual_causes==expected_causes,
            'expected_findings':sorted(expected),'expected_root_causes':sorted(expected_causes)}


class ScenarioGateway:
    mode = 'synthetic'
    def __init__(self, public):
        if set(public) != {'target','signals','checks'}:
            raise ValueError('public fixture must not contain evaluator metadata')
        self._public = deepcopy(public)

    def describe(self, names):
        return [{'name':n,'description':'Read a fictional lab observation; no network access'} for n in names]

    async def call(self, tool, params):
        if params.get('url') != self._public['target']:
            return {'status':'refused','error':'fixture target mismatch'}
        if tool=='observe_signals':
            return {'status':'completed','signals':deepcopy(self._public['signals'])}
        if tool=='independent_check':
            check=self._public['checks'].get(params.get('candidate'))
            return deepcopy(check) if check else {'status':'inconclusive'}
        return {'status':'refused','error':'fixture tool not allowed'}
