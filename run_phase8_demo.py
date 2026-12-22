"""Reproducible scenario smoke test using Agent, A2A, EvidenceStore and Coordinator decision rules."""
import argparse
import asyncio
import json
from pathlib import Path
from agents.base import Agent
from agents.coordinator import Coordinator
from agents.validator import ValidatorAgent
from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.messages import Message
from core.scenarios import ScenarioGateway, load_public, scenario_ids, score


class FixtureModel:
    """Deterministic model stub: reads observations, never loads scenario files or truth."""
    def __init__(self, role, target):
        self.role,self.target=role,target
        self.calls=self.tokens=0
    async def chat(self,messages):
        self.calls+=1
        obs=[json.loads(m['content'][13:]) for m in messages if m['content'].startswith('Observation: ')]
        if not obs:
            if self.role=='discover':
                answer={'action':'tool','tool':'observe_signals','params':{'url':self.target}}
            else:
                claim=messages[1]['content'].split('"')[1]
                answer={'action':'tool','tool':'independent_check','params':{'url':self.target,'candidate':claim}}
        elif self.role=='discover':
            answer={'action':'final','summary':'Fictional signals','claims':[x['candidate'] for x in obs[-1].get('signals',[])]}
        else:
            last=obs[-1]
            verdict={'positive':'confirmed','negative':'rejected'}.get(last.get('outcome'),'uncertain') if last.get('status')=='completed' else 'uncertain'
            answer={'action':'final','verdict':verdict,'confidence':.95,'summary':last.get('diagnostic_signal') or 'No positive evidence'}
        return json.dumps(answer)


async def investigate(public):
    """Controller sends only target and claims; the private answer key is not an input."""
    bus,store,gateway=MessageBus(),EvidenceStore(),ScenarioGateway(public)
    target=public['target']
    scout=Agent('diagnostic','Read fictional signals',['observe_signals'],bus,store,gateway,FixtureModel('discover',target))
    validator=ValidatorAgent(bus,store,gateway,FixtureModel('verify',target))
    validator.allowed_tools=['independent_check']
    coordinator=Coordinator(bus,store,timeout=1)
    await bus.send(Message('coordinator','diagnostic','task',{'task':f'Inspect fixture target {target}'}))
    await scout.handle(await bus.receive('diagnostic'))
    claims=[m for m in bus.log if m.type=='claim']
    decisions,causes=[],set()
    for claim in claims:
        fid=claim.content['finding_id']
        await bus.send(Message('coordinator','validator','verify_request',{'finding_id':fid,'claim':claim.content['claim'],'target':target}))
        await validator.handle(await bus.receive('validator'))
        response=bus.log[-1]
        decision,reason=coordinator.decide(response,claim.sender)
        store.add_verdict(fid,'coordinator',decision,reason)
        decisions.append({'claim':claim.content['claim'],'decision':decision,'evidence_refs':response.evidence_refs})
        if decision=='confirmed':
            for ref in response.evidence_refs:
                raw=store.observations[ref]['raw']
                if raw.get('diagnostic_signal'): causes.add(raw['diagnostic_signal'])
    return {'decisions':decisions,'root_causes':sorted(causes),'messages':bus.stats()['messages']}


async def main(seed=42):
    results=[]
    for ident in scenario_ids(seed):
        result=await investigate(load_public(ident))
        evaluation=score(ident,result['decisions'],result['root_causes'])
        results.append({**result,**evaluation})
        print(ident,evaluation['type'],'TP',evaluation['tp'],'FP',evaluation['fp'],'FN',evaluation['fn'],'root cause',evaluation['root_cause_correct'])
    output={'mode':'synthetic','seed':seed,'cases':results,'root_cause_accuracy':sum(x['root_cause_correct'] for x in results)/len(results)}
    path=Path('results/phase8_synthetic.json');path.parent.mkdir(exist_ok=True);path.write_text(json.dumps(output,indent=2))
    print('Root-cause accuracy:',output['root_cause_accuracy'],'|',path)
    return output

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--seed',type=int,default=42);a=p.parse_args();asyncio.run(main(a.seed))
