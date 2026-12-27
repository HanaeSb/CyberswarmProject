"""Phase 12: atomic, local-only telemetry for existing fixture workflows.
No evaluator truth is accepted by this collector. The dashboard is a reader only.
"""
import contextvars
import json
import os
import time
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path


def now():
    return datetime.now(timezone.utc).isoformat()


class Trace:
    def __init__(self, directory, title, mode, metadata=None):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.id = uuid.uuid4().hex
        self.path = self.directory / f'{self.id}.json'
        self.title, self.mode, self.metadata = title, mode, metadata or {}
        self.created = now()
        self.started = time.monotonic()
        self.status = 'running'
        self.bus = self.store = self.coord = None
        self.agents = {}
        self.tools = []
        self.result = {}
        self.error = None
        self._actor = contextvars.ContextVar('trace_actor', default=None)
        self.publish()

    def attach(self, bus, store, gateway, coord):
        self.bus, self.store, self.coord = bus, store, coord
        old_send, old_call = bus.send, gateway.call

        async def send(msg):
            await old_send(msg)
            self.publish()

        async def call(tool, params):
            item = {'id':uuid.uuid4().hex[:12], 'agent':self._actor.get() or 'unattributed',
                    'tool':tool, 'params':params, 'started':now(), 'status':'running'}
            self.tools.append(item)
            self.publish()
            t = time.monotonic()
            try:
                result = await old_call(tool, params)
                item['status'] = result.get('status', 'returned') if isinstance(result, dict) else 'returned'
                return result
            except BaseException:
                item['status'] = 'error'
                raise
            finally:
                item['duration_s'] = round(time.monotonic()-t, 6)
                item['finished'] = now()
                self.publish()

        bus.send, gateway.call = send, call
        self.publish()

    def register(self, agent):
        self.agents[agent.name] = agent
        old_use = agent.use_tool
        old_handle = agent.handle

        async def use(tool, params):
            token = self._actor.set(agent.name)
            try:
                ref, result = await old_use(tool, params)
                self.publish()
                return ref, result
            finally:
                self._actor.reset(token)

        async def handle(msg):
            token = self._actor.set(agent.name)
            try:
                return await old_handle(msg)
            finally:
                self._actor.reset(token)
                self.publish()

        agent.use_tool, agent.handle = use, handle
        self.publish()

    def finish(self, result):
        self.result = result
        self.status = 'completed'
        self.publish()

    def fail(self, exc):
        self.error = f'{type(exc).__name__}: {exc}'[:1000]
        self.status = 'failed'
        self.publish()

    def snapshot(self):
        coord = self.coord
        messages = [m.to_dict() for m in self.bus.log] if self.bus else []
        observations = [{'id':k, **v} for k,v in self.store.observations.items()] if self.store else []
        hypotheses = [asdict(f) for f in self.store.findings.values()] if self.store else []
        names = set(self.agents) | {m[k] for m in messages for k in ('sender','receiver')}
        if coord: names.add(coord.name)
        roster=[]
        for name in sorted(names):
            a = self.agents.get(name)
            roster.append({'name':name,'role':a.role if a else ('Decision routing' if coord and name==coord.name else 'Message participant'),
                           'allowed_tools':a.allowed_tools if a else [],
                           'messages_sent':sum(m['sender']==name for m in messages),
                           'messages_received':sum(m['receiver']==name for m in messages),
                           'tool_calls':len(a.tool_calls) if a else None,
                           'blocked_calls':a.blocked_calls if a else None})
        stats = self.bus.stats() if self.bus else {}
        cost = {'messages':stats.get('messages',0), 'message_chars':stats.get('total_chars',0),
                'gateway_calls':len(self.tools),'blocked_calls':sum(a.blocked_calls for a in self.agents.values()),
                'duplicate_calls':sum(a.duplicate_calls for a in self.agents.values()),
                'duration_s':round(time.monotonic()-self.started,3),
                'llm_calls':None,'total_units':None,'budget_limit':None,
                'unit_label':'not measured in this demo'}
        for k in ('llm_calls','total_units','budget_limit','prompt_units','completion_units','budget_denied','budget_overrun','duration_s'):
            if k in self.result: cost[k]=self.result[k]
        if cost['total_units'] is not None:
            cost['unit_label']='Ollama reported tokens' if self.mode=='ollama_fixture' else 'synthetic proxy units (not tokens)'
        decisions = self.result.get('decisions', self.result.get('findings', coord.decisions if coord else []))
        remediation = self.result.get('remediation',coord.fixes if coord else [])
        return {'schema_version':1,'id':self.id,'title':self.title,'mode':self.mode,'status':self.status,
                'created':self.created,'updated':now(),'metadata':self.metadata,'error':self.error,
                'agents':roster,'messages':messages,'hypotheses':hypotheses,'tool_calls':self.tools,
                'evidence':observations,'trust':{'scores':coord.trust.all_scores() if coord else {},
                'history':[{'agent':a,'verdict':v,'score':s} for a,v,s in coord.trust.history] if coord else [],
                'enabled':coord.use_trust if coord else None}, 'decisions':decisions,'cost':cost,
                'diagnosis':{'root_causes':self.result.get('root_causes'),
                             'recon':self.result.get('recon'),
                             'selection':self.result.get('selection',coord.selections if coord else []),
                             'selected_agents':self.result.get('selected_agents',[]),
                             'remediation':remediation,
                             'report_file':self.result.get('report_file'),
                             'notes':self.result.get('notes')},
                'metrics':self.result.get('metrics',{})}

    def publish(self):
        # A reader sees either the previous or the next complete snapshot, never a half-written file.
        tmp=self.path.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.snapshot(), ensure_ascii=False, default=str, allow_nan=False),encoding='utf-8')
        os.replace(tmp,self.path)
