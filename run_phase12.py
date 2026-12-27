"""Phase 12 worker. Fixed offline demos only; no arbitrary targets or live scanning."""
import argparse
import asyncio
import os
from pathlib import Path
from core.telemetry import Trace
from core.evaluation import investigate, evaluate_case, FAULTS
from core.model_profiles import installed_models
from core.scenarios import load_public
from core.trust import TrustTracker
from run_phase7_demo import episode as specialists
from agents import reporting
from run_phase9_demo import episode as repair

VARIANTS={'good':{},'regression':{'fix':'disable_search'},'denied':{'approved':False},
          'ineffective':{'failure':'ineffective'},'timeout':{'failure':'retest'},
          'health_error':{'failure':'health'},'wrong_target':{'target':'http://localhost:8081'}}

async def execute(args):
    directory=Path(args.results)/'dashboard'
    reporting.REPORT_DIR=Path(args.results)/'reports'
    reporting.REPORT_DIR.mkdir(parents=True,exist_ok=True)
    jobs=['specialists','fixture','remediation'] if args.demo=='all' else [args.demo]
    traces=[]
    for job in jobs:
        mode='ollama_fixture' if job=='fixture' and args.model else 'synthetic'
        title={'specialists':'Specialized agents · Phase 7','fixture':f'Scenario {args.case} · {args.setup} · {args.fault}',
               'remediation':f'Remediation · {args.variant}'}[job]
        metadata={'demo':job}
        if job=='fixture': metadata.update(case=args.case,setup=args.setup,fault=args.fault,seed=args.seed,model=args.model,validator_model=args.validator_model)
        if job=='remediation': metadata.update(variant=args.variant)
        trace=Trace(directory,title,mode,metadata)
        try:
            if job=='specialists':
                result, _, _, _, _=await specialists(trace=trace)
                result['notes']='Specialist integration with fictional service and CVE observations. PDF generation skipped.'
            elif job=='remediation':
                r=await repair(trace=trace,**VARIANTS[args.variant]);result={'remediation':[r['fix']],
                    'notes':f"Synthetic pre-confirmed baseline; original unchanged: {r['original_unchanged']}; copy removed: {r['copy_removed']}."}
            else:
                public=load_public(args.case);models=None
                if args.model:
                    models={'single':args.model,'scout':args.model,'validator':args.validator_model or args.model}
                    available=await installed_models();missing=set(models.values())-set(available)
                    if missing: raise ValueError('Models not installed: '+', '.join(sorted(missing)))
                result=await investigate(public,args.setup,args.trust,args.fault,TrustTracker(),args.seed,args.budget,models,trace=trace)
                score=evaluate_case(args.case,public,result)
                # Only aggregate score values enter telemetry, not expected findings or causes.
                result['metrics']={k:score[k] for k in ('tp','fp','fn','tn','root_cause_correct','confirmed_count','verified_count')}
            trace.finish(result)
            traces.append(trace.path)
            print(f'{trace.id} | {trace.status} | {title}',flush=True)
        except BaseException as exc:
            trace.fail(exc)
            raise
    return traces


def parse_args():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--demo',choices=['all','specialists','fixture','remediation'],default='all')
    p.add_argument('--results',default=os.getenv('CYBERSWARM_RESULTS','results'))
    p.add_argument('--case',choices=[f'{i:02}' for i in range(1,11)],default='10')
    p.add_argument('--setup',choices=['single','fixed','dynamic'],default='dynamic')
    p.add_argument('--fault',choices=FAULTS,default='none')
    p.add_argument('--trust',action=argparse.BooleanOptionalAction,default=True)
    p.add_argument('--seed',type=int,default=42);p.add_argument('--budget',type=int,default=12000)
    p.add_argument('--variant',choices=list(VARIANTS),default='good')
    p.add_argument('--model',help='Installed local Ollama model; fixtures only')
    p.add_argument('--validator-model',help='Optional distinct installed Validator model')
    a=p.parse_args()
    if a.budget<=0 or (a.validator_model and not a.model):p.error('Positive budget and baseline model required')
    return a

if __name__=='__main__': asyncio.run(execute(parse_args()))
