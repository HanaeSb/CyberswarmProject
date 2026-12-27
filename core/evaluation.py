"""Phases 10–11: offline scenarios, actual A2A classes, no live scanning."""
import json
import random
import time
from collections import defaultdict
from agents.base import Agent
from agents.coordinator import Coordinator
from agents.validator import ValidatorAgent
from core.bus import MessageBus
from core.evidence import EvidenceStore
from core.messages import Message
from core.trust import TrustTracker
from core.scenarios import ScenarioGateway, score
from core.faults import FaultyLLM
from core.model_profiles import Budget, BudgetedModel

SETUPS = ('single','fixed','dynamic')
FAULTS = ('none','hallucinate','silent','misread','rubberstamp','stale','contradict','lie')

class FixtureGateway(ScenarioGateway):
    async def call(self, tool, params):
        if not isinstance(params,dict): return {'status':'refused'}
        raw=await super().call(tool,params)
        if tool=='observe_signals' and raw.get('status')=='completed':
            raw['vulnerable']=bool(raw['signals']) # preliminary flag, NOT ground truth
        if tool=='independent_check': raw['candidate']=params.get('candidate')
        return raw
    def describe(self,names):
        desc={'observe_signals':'Read preliminary candidate IDs and signals; params: url.',
              'independent_check':'Check ONE candidate ID; params: url, candidate. Returns outcome and diagnostic_signal.'}
        return [{'name':n,'description':desc[n]} for n in names]

class Scout(Agent):
    def system_prompt(self):
        return super().system_prompt()+ (' Use exact candidate IDs from observations. First observe_signals. '
            + ('Then independently_check each candidate using independent_check (same agent, not independent agent verification). '
               'Return only positive candidates in claims; summary must be a JSON-encoded object mapping candidate IDs to diagnostic_signal strings.'
               if self.name=='single' else 'Report all preliminary candidate IDs as hypotheses, not confirmed findings.'))

class FixtureValidator(ValidatorAgent):
    def system_prompt(self):
        return ('Verify ONE fictional candidate using independent_check. Call the tool with exact target URL and candidate ID. '
                'Return JSON only: {"action":"tool","tool":"independent_check","params":{"url":"...","candidate":"..."}}. '
                'Then return {"action":"final","verdict":"confirmed|rejected|uncertain","confidence":0.95,"summary":"..."}. '
                'Positive completed check means confirmed, negative completed means rejected, otherwise uncertain. '
                'For confirmed, summary must be exactly the diagnostic_signal string. Do not invent evidence.')

class Scripted:
    def __init__(self,role,target): self.role,self.target=role,target
    async def chat(self,messages):
        obs=[]
        for m in messages:
            if m['content'].startswith('Observation: '):
                try: obs.append(json.loads(m['content'][13:]))
                except ValueError: pass
        def tool(name,**params): return {'action':'tool','tool':name,'params':{'url':self.target,**params}}
        if self.role=='validator':
            if not obs: out=tool('independent_check',candidate=messages[1]['content'].split('"')[1])
            else:
                r=obs[-1]; out={'action':'final','verdict':{'positive':'confirmed','negative':'rejected'}.get(r.get('outcome'),'uncertain'),
                    'confidence':.95,'summary':r.get('diagnostic_signal') or 'No positive evidence'}
        elif not obs: out=tool('observe_signals')
        else:
            ids=[x['candidate'] for x in obs[0].get('signals',[]) if obs[0].get('vulnerable')]
            if self.role=='single':
                checked={x.get('candidate'):x for x in obs[1:]}
                missing=[c for c in ids if c not in checked]
                if missing: out=tool('independent_check',candidate=missing[0])
                else:
                    good={c:r['diagnostic_signal'] for c,r in checked.items() if r.get('outcome')=='positive'}
                    out={'action':'final','claims':list(good),'summary':json.dumps(good)}
            else: out={'action':'final','claims':ids,'summary':'Preliminary signals'}
        return json.dumps(out)

async def investigate(public,setup,trust_enabled,fault,trust,seed,limit,models=None,trace=None):
    """No private truth input. A synchronous A2A fixture driver uses coordinator rules.
    Same candidate tools available to single (self-check) and MAS (separate validators)."""
    start=time.perf_counter(); target=public['target']; bus=MessageBus();store=EvidenceStore(); gateway=FixtureGateway(public)
    budget=Budget(limit,'ollama' if models else 'synthetic'); wrappers=[]; agents=[]
    def model(role,name):
        llm=BudgetedModel(models[role] if models else 'scripted',budget,seed,
                          scripted=None if models else Scripted(role,target))
        # Validator-only faults have no equivalent separate validator in single.
        victim='validator' if fault in ('rubberstamp','contradict') else ('single' if setup=='single' else 'web')
        if fault!='none' and name==victim:
            key=json.dumps(['observe_signals',{'url':target}],sort_keys=True)
            llm=FaultyLLM(llm,fault,fake_claim='fictional_candidate',stale_observations={key:{'status':'completed','signals':[],'vulnerable':False}})
            wrappers.append(llm)
        return llm
    def scout(name):
        role='single' if name=='single' else 'scout'
        a=Scout(name,'Investigate fictional signals', ['observe_signals','independent_check'] if role=='single' else ['observe_signals'],bus,store,gateway,model(role,name),max_steps=6); agents.append(a)
        if trace: trace.register(a)
        return a
    async def dispatch(agent,msg):
        await bus.send(msg); incoming=await bus.receive(agent.name)
        drop=getattr(agent.llm,'should_drop_reply',None)
        if not (drop and drop()): await agent.handle(incoming)
        return [m for m in bus.log if m.sender==agent.name and m.receiver=='coordinator' and m.type in ('claim','info','verdict')]
    decisions=[];causes=set(); selected=[]
    coord=Coordinator(bus,store,trust=trust,use_trust=trust_enabled,dynamic=setup=='dynamic',web_team=['web','backup'] if setup=='dynamic' else ['web'],rng=random.Random(seed),explore=0)
    if trace: trace.attach(bus,store,gateway,coord)
    if setup=='single':
        a=scout('single'); selected=['single']
        replies=await dispatch(a,Message('coordinator',a.name,'task',{'task':f'Inspect fixture target {target}'}))
        for m in replies:
            if m.type!='claim': continue
            c=m.content['claim']; decisions.append({'claim':c,'decision':'confirmed','independently_verified':False})
            try:
                mapping=json.loads(m.content['summary']); cause=mapping.get(c)
                if isinstance(cause,str):causes.add(cause)
            except (ValueError,AttributeError,TypeError):pass
    else:
        # All fixtures are HTTP lab endpoints. Recon is deterministic routing metadata,
        # not a separately evaluated model; the scout sees only the target/task.
        await bus.send(Message('recon','coordinator','info',{'summary':'HTTP fixture endpoint'}))
        await bus.receive('coordinator')
        selected=coord.select_agents(['HTTP fixture endpoint'])
        a=scout(selected[0])
        replies=await dispatch(a,Message('coordinator',a.name,'task',{'task':f'Inspect fixture target {target}'})) if selected else []
        vals=[]
        for name in ('validator','validator2'):
            v=FixtureValidator(bus,store,gateway,model('validator',name),name=name,max_steps=3);v.allowed_tools=['independent_check'];agents.append(v);vals.append(v)
            if trace: trace.register(v)
        seen=set()
        for m in replies:
            if m.type!='claim' or not isinstance(m.content['claim'],str) or m.content['claim'] in seen:continue
            c=m.content['claim']; seen.add(c); fid=m.content['finding_id']; votes={}
            for v in vals:
                answer=await dispatch(v,Message('coordinator',v.name,'verify_request',{'finding_id':fid,'claim':c,'target':target}))
                votes[v.name]=next((x for x in reversed(answer) if x.content.get('finding_id')==fid),None)
            decision,reason=coord.decide_many(votes,claimant=a.name)
            # Verification metric checks actual independent, completed and matching observations.
            supporting=[]
            for v,answer in votes.items():
                if answer is None or answer.content.get('verdict')!='confirmed':continue
                for ref in answer.evidence_refs:
                    o=store.observations.get(ref,{}) ; raw=o.get('raw',{})
                    if o.get('agent')==v and raw.get('candidate')==c and raw.get('status')=='completed' and raw.get('outcome')=='positive':
                        supporting.append(answer);break
            independent=decision=='confirmed' and bool(supporting)
            if independent:
                causes.update(x.content.get('reason','') for x in supporting if x.content.get('reason'))
            store.add_verdict(fid,'coordinator',decision,reason);trust.update(a.name,decision)
            decisions.append({'claim':c,'decision':decision,'independently_verified':independent})
    # No invented root cause for unsupported decisions; unverified confirms remain false positives if wrong.
    return {'decisions':decisions,'root_causes':sorted(causes),'selected_agents':selected,
            'trust_scores':trust.all_scores(),'fault_injections':sum(x.injected for x in wrappers),
            'messages':bus.stats()['messages'],'message_chars':bus.stats()['total_chars'],
            'tool_calls':sum(len(a.tool_calls) for a in agents),'duplicate_calls':sum(a.duplicate_calls for a in agents),
            'blocked_calls':sum(a.blocked_calls for a in agents),'llm_calls':budget.calls,
            'prompt_units':budget.prompt,'completion_units':budget.completion,'total_units':budget.used,
            'budget_limit':limit,'budget_denied':budget.denied,'budget_overrun':budget.overshoot,
            'duration_s':round(time.perf_counter()-start,6)}


def evaluate_case(case_id,public,result):
    base=score(case_id,result['decisions'],result['root_causes'])
    expected=set(base['expected_findings']); neg=set(public['checks'])-expected
    confirmed={d['claim'] for d in result['decisions'] if d['decision']=='confirmed'}
    verified={d['claim'] for d in result['decisions'] if d['decision']=='confirmed' and d['independently_verified']}
    return {**base,'tn':len(neg-confirmed),'known_fp':len(neg&confirmed),'negative_candidates':len(neg),
            'out_of_universe_fp':len(confirmed-set(public['checks'])),'confirmed_count':len(confirmed),'verified_count':len(verified),
            'uncertain_count':len({d['claim'] for d in result['decisions'] if d['decision']=='uncertain'})}


def ratio(a,b): return a/b if b else None

def aggregate(rows):
    good=[r for r in rows if not r['budget_overrun'] and not r.get('error')]
    def s(k):return sum(r.get(k,0) for r in good)
    tp,fp,fn=s('tp'),s('fp'),s('fn')
    return {'episodes':len(rows),'valid_episodes':len(good),'budget_overruns':sum(r['budget_overrun'] for r in rows),
        'budget_denials':s('budget_denied'),'tp':tp,'fp':fp,'fn':fn,'tn':s('tn'),
        'precision':ratio(tp,tp+fp),'recall':ratio(tp,tp+fn),'detection_rate':ratio(tp,tp+fn),
        'f1':ratio(2*tp,2*tp+fp+fn),'false_positive_rate':ratio(s('known_fp'),s('negative_candidates')),
        'out_of_universe_fp':s('out_of_universe_fp'),'independent_verification_rate':ratio(s('verified_count'),s('confirmed_count')),
        'root_cause_accuracy':ratio(s('root_cause_correct'),len(good)), 'uncertain_count':s('uncertain_count'),
        'mean_units':ratio(s('total_units'),len(good)),'mean_duration_s':ratio(s('duration_s'),len(good)),
        **{k:s(k) for k in ('fault_injections','messages','message_chars','tool_calls','duplicate_calls','blocked_calls','llm_calls','prompt_units','completion_units','total_units')}}
