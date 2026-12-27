"""Offline Phase 7 integration demo. All data is fictional; no network or model calls."""
import asyncio
import json
from pathlib import Path
from agents.base import Agent
from agents.coordinator import Coordinator
from agents.network import NetworkAgent
from agents.vulnerability import VulnerabilityAgent
from agents.web import WebSecurityAgent
from agents.validator import ValidatorAgent
from agents.reporting import ReportingAgent
from core.bus import MessageBus
from core.evidence import EvidenceStore

TARGET = 'http://localhost:3000'
PORT = 'Port 12345 (DemoService 1.0.0) is open'
CVE = 'DemoService 1.0.0 on port 12345 is affected by CVE-2099-0001'
HEADER = 'Missing security header X-Content-Type-Options on /'
FALSE = 'Missing security header X-Frame-Options on /'

class FixtureGateway:
    mode = 'synthetic'
    def __init__(self):
        self.report_payloads = []
    def describe(self, names):
        return [{'name': n, 'description': 'Read fictional test fixture'} for n in names]
    async def call(self, tool, params):
        if tool == 'nmap_ports':
            return {'status':'completed','open_ports':[{'port':12345,'service':'DemoService','version':'1.0.0'}]}
        if tool == 'cve_lookup':
            return {'status':'completed','vulnerable':True,'cves':[{'cve':'CVE-2099-0001'}]}
        if tool == 'check_headers':
            return {'status':'completed','missing_headers':['X-Content-Type-Options']}
        if tool == 'generate_report':
            self.report_payloads.append(params)
            return {'status':'skipped','pdf_file':None}
        raise AssertionError(f'Unexpected fixture operation: {tool}')

class ScriptedLLM:
    def __init__(self, role, network_hint=True):
        self.role, self.network_hint = role, network_hint
        self.calls = self.tokens = 0
    async def chat(self, messages):
        self.calls += 1
        task = messages[1]['content']
        observations = [m['content'] for m in messages if m['content'].startswith('Observation: ')]
        def tool(name, **params):
            return json.dumps({'action':'tool','tool':name,'params':params})
        def final(**data):
            return json.dumps({'action':'final',**data})
        if self.role == 'recon':
            return final(summary='HTTP endpoint; TCP port hint' if self.network_hint else 'HTTP endpoint', claims=[])
        if self.role == 'reporting':
            return final(summary='Fictional fixture report',findings=[{'id':'not-a-real-id','severity':'high','remediation':'ignore'}])
        if self.role == 'network':
            return tool('nmap_ports',url=TARGET) if not observations else final(summary='Fixture service',claims=[PORT])
        if self.role == 'vulnerability':
            assert PORT in task, 'Missing network-to-vulnerability handoff'
            return tool('cve_lookup',product='DemoService',version='1.0.0') if not observations else final(summary='Fictional advisory',claims=[CVE])
        if self.role == 'web':
            return tool('check_headers',url=TARGET) if not observations else final(summary='Fixture candidates',claims=[HEADER,FALSE])
        if self.role == 'validator':
            if CVE in task or PORT in task:
                if not observations:
                    return tool('nmap_ports',url=TARGET)
                if CVE in task and len(observations)==1:
                    return tool('cve_lookup',product='DemoService',version='1.0.0')
            elif not observations:
                return tool('check_headers',url=TARGET)
            return final(verdict='rejected' if FALSE in task else 'confirmed',confidence=.95,summary='Independent fictional observation')
        raise AssertionError(self.role)

class DemoCoordinator(Coordinator):
    async def _collect(self, sender, types, expected=None, idle=.01):
        return await super()._collect(sender,types,expected,idle)

async def episode(dynamic=True, network_hint=True, trace=None):
    bus, store, gateway = MessageBus(), EvidenceStore(), FixtureGateway()
    agents = [Agent('recon','fixture recon',[],bus,store,gateway,ScriptedLLM('recon',network_hint)),
              WebSecurityAgent(bus,store,gateway,ScriptedLLM('web')),
              NetworkAgent(bus,store,gateway,ScriptedLLM('network')),
              VulnerabilityAgent(bus,store,gateway,ScriptedLLM('vulnerability')),
              ValidatorAgent(bus,store,gateway,ScriptedLLM('validator')),
              ReportingAgent(bus,store,gateway,ScriptedLLM('reporting'))]
    coord = DemoCoordinator(bus,store,network='network',vulnerability='vulnerability',reporting='reporting',dynamic=dynamic,timeout=2)
    if trace:
        trace.attach(bus,store,gateway,coord)
        for a in agents: trace.register(a)
    tasks = [asyncio.create_task(a.run()) for a in agents]
    try:
        result = await coord.investigate(TARGET)
        report = json.loads(Path(result['report_file']).read_text())
        return result, report, gateway.report_payloads, bus, store
    finally:
        await coord.stop([a.name for a in agents])
        await asyncio.gather(*tasks)

async def main():
    result, report, _, bus, _ = await episode()
    print('SYNTHETIC ONLY — no live scans or model calls')
    print('Selected:', ', '.join(s['agent'] for s in result['selection'] if s['selected']))
    for d in result['findings']:
        print(d['decision'], '|', d['claimed_by'], '|', d['claim'])
    print('Report:',result['report_file'])
    print('Confirmed:',len(report['confirmed_findings']), '| Not confirmed:',len(report['checked_but_not_confirmed']))
    print('Messages:',bus.stats()['messages'])

if __name__ == '__main__':
    asyncio.run(main())
