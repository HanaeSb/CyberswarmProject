"""Offline remediation integration: no Docker, external network or exploit execution."""
import asyncio
import json
import re
from pathlib import Path
from agents.remediation import RemediationAgent
from agents.validator import ValidatorAgent
from agents.coordinator import Coordinator
from core.bus import MessageBus
from core.evidence import EvidenceStore

TARGET='http://localhost:3000'
COPY='http://localhost:3001'
CLAIM='SQL injection on /rest/products/search (parameter q)'

class CopyGateway:
    mode='synthetic'
    def __init__(self, failure=None):
        self.original={'vulnerable':True,'app_ok':True}
        self.copy=None
        self.failure=failure
        self.calls=[]
    def describe(self,names):
        return [{'name':n,'description':'Synthetic disposable copy operation'} for n in names]
    async def call(self,tool,params):
        self.calls.append(tool)
        if tool=='sandbox_create':
            self.copy=dict(self.original)
            return {'status':'completed','sandbox_url':COPY}
        if tool=='sandbox_apply' and self.copy is not None:
            if self.failure!='ineffective': self.copy['vulnerable']=False
            self.copy['app_ok']=params['fix']!='disable_search'
            return {'status':'completed'}
        if tool=='health_check' and params.get('url')==COPY and self.copy is not None:
            return {'status':'failed' if self.failure=='health' else 'completed','app_ok':self.copy['app_ok']}
        if tool=='sqlmap_endpoint' and params.get('url')==COPY+'/rest/products/search' and self.copy is not None:
            vulnerable=self.copy['vulnerable']
            return {'status':'timeout' if self.failure=='retest' else 'completed','url':params['url'],'param':params['param'],'http_status':200,'vulnerable':vulnerable,
                    'verdict_line':'identified the following injection point' if vulnerable else 'parameters do not appear to be injectable'}
        return {'status':'refused'}
    async def cleanup_sandbox(self):
        self.copy=None
        return {'status':'completed'}

class Model:
    def __init__(self,role,fix='parameterize_search'):
        self.role,self.fix=role,fix
        self.calls=self.tokens=0
    async def chat(self,messages):
        self.calls+=1
        if self.role=='repair':
            ids=re.findall(r'- id ([^:]+):',messages[-1]['content'])
            return json.dumps({'action':'final','fixes':[{'id':i,'fix':self.fix,'why':'Fixture choice'} for i in ids]})
        obs=[json.loads(m['content'][13:]) for m in messages if m['content'].startswith('Observation: ')]
        if not obs:
            return json.dumps({'action':'tool','tool':'sqlmap_endpoint','params':{'url':COPY+'/rest/products/search','param':'q'}})
        # Deliberately optimistic even for timeout: the coordinator must fail closed.
        return json.dumps({'action':'final','verdict':'confirmed' if obs[-1]['vulnerable'] else 'rejected','confidence':.95,'summary':'Synthetic re-test'})

async def episode(fix='parameterize_search',approved=True,failure=None,target=TARGET,trace=None):
    bus,store,gateway=MessageBus(),EvidenceStore(),CopyGateway(failure)
    async def approval(plan): return approved
    repair=RemediationAgent(bus,store,gateway,Model('repair',fix),approve=approval)
    validator=ValidatorAgent(bus,store,gateway,Model('validator'))
    coord=Coordinator(bus,store,remediation='remediation',timeout=1)
    if trace:
        trace.attach(bus,store,gateway,coord)
        for a in (repair,validator): trace.register(a)
    f=store.add_hypothesis(CLAIM,'web',[])
    store.add_verdict(f.id,'coordinator','confirmed','Fixture baseline')
    coord.decisions=[{'finding_id':f.id,'claim':CLAIM,'decision':'confirmed'}]
    tasks=[asyncio.create_task(a.run()) for a in (repair,validator)]
    try:
        fixes=await coord.remediate(target)
        return {'fix':fixes[0],'original_unchanged':gateway.original=={'vulnerable':True,'app_ok':True},'copy_removed':gateway.copy is None,'tool_calls':gateway.calls}
    finally:
        await coord.stop(['remediation','validator']);await asyncio.gather(*tasks)

async def main():
    cases=[('good',{}),('regression',{'fix':'disable_search'}),('denied',{'approved':False}),('ineffective',{'failure':'ineffective'}),('timeout',{'failure':'retest'}),('health_error',{'failure':'health'}),('wrong_target',{'target':'http://localhost:8081'})]
    output={'mode':'synthetic','cases':{}}
    for name,args in cases:
        result=await episode(**args);output['cases'][name]=result
        print(name,':',result['fix']['status'])
    path=Path('results/phase9_synthetic.json');path.parent.mkdir(exist_ok=True);path.write_text(json.dumps(output,indent=2));print(path)
    return output
if __name__=='__main__': asyncio.run(main())
