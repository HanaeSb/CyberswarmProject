"""Run repeated synthetic experiments; optional local Ollama mode over SAME fixtures."""
import argparse
import asyncio
import csv
import json
from pathlib import Path
from collections import defaultdict
import random
from core.evaluation import investigate,evaluate_case,aggregate,SETUPS,FAULTS
from core.model_profiles import installed_models
from core.scenarios import load_public,scenario_ids
from core.trust import TrustTracker
from run_phase9_demo import episode

CONFIGS=[('single',False),('fixed',False),('fixed',True),('dynamic',False),('dynamic',True)]

async def run(out, seeds, limit, faults, configs=CONFIGS, profiles=None, cases=None):
    out=Path(out);out.mkdir(parents=True,exist_ok=True)
    profiles=profiles or {'scripted':None};rows=[];summaries=[]
    mode='ollama_fixture' if any(profiles.values()) else 'synthetic'
    digests={}
    if mode=='ollama_fixture':
        available=await installed_models()
        required={name for p in profiles.values() if p for name in p.values()}
        missing=required-set(available)
        if missing: raise SystemExit('Missing local Ollama models: '+', '.join(sorted(missing))+'; install explicitly first.')
        digests={m:available[m] for m in sorted(required)}
    manifest={'mode':mode,'budget_limit':limit,'budget_unit':'reported Ollama prompt+completion tokens' if mode=='ollama_fixture' else 'regex proxy units (not actual model tokens)',
              'seeds':seeds,'faults':faults,'configs':configs,'profiles':profiles,'model_digests':digests,'cases':cases or sorted(scenario_ids()),
              'scope':'offline scenario fixtures only; no live scanning','recon':'deterministic routing; scout and validators evaluated','budget_policy':'shared per case; deny calls on estimated exhaustion; measured overruns excluded and counted'}
    (out/'manifest.json').write_text(json.dumps(manifest,indent=2))
    for profile,models in profiles.items():
        for setup,use_trust in configs:
            for fault in faults:
                group=[]; repeat=[]
                for seed in seeds:
                    trust=TrustTracker(); current=[]
                    ids=[c for c in scenario_ids(seed) if not cases or c in cases]
                    for cid in ids:
                        public=load_public(cid)
                        base={'profile':profile,'setup':setup,'trust':use_trust,'fault':fault,'seed':seed,'case_id':cid}
                        try:
                            r=await investigate(public,setup,use_trust,fault,trust,seed,limit,models)
                            row={**base,**r,**evaluate_case(cid,public,r)}
                        except Exception as e:
                            row={**base,'budget_overrun':False,'error':f'{type(e).__name__}: {e}'}
                        rows.append(row);group.append(row);current.append(row)
                        # persist partial work in case a local model run is interrupted
                        with (out/'episodes.jsonl').open('a',encoding='utf-8') as f:f.write(json.dumps(row)+'\n')
                    repeat.append({'seed':seed,**aggregate(current)})
                summary={'profile':profile,'setup':setup,'trust':use_trust,'fault':fault,**aggregate(group),'per_seed':repeat}
                summaries.append(summary)
                print(profile,setup,use_trust,fault,'recall',summary['recall'],'valid',summary['valid_episodes'],'/',summary['episodes'],flush=True)
    baseline={(r['profile'],r['setup'],r['trust']):r for r in summaries if r['fault']=='none'}
    for r in summaries:
        b=baseline.get((r['profile'],r['setup'],r['trust']),{})
        r['recall_delta_vs_clean']=r['recall']-b['recall'] if r['recall'] is not None and b.get('recall') is not None else None
    (out/'summary.json').write_text(json.dumps(summaries,indent=2))
    csv_rows=[{k:v for k,v in r.items() if k!='per_seed'} for r in summaries]
    with (out/'summary.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(csv_rows[0]));w.writeheader();w.writerows(csv_rows)
    if mode=='synthetic':
        # Separate Phase 9 verification suite, NOT an end-to-end detection-to-fix rate.
        variants=[('good',{}),('regression',{'fix':'disable_search'}),('denied',{'approved':False}),('ineffective',{'failure':'ineffective'}),('timeout',{'failure':'retest'}),('health_error',{'failure':'health'}),('wrong_target',{'target':'http://localhost:8081'})]
        remediation=[]
        for seed in seeds:
            for name,kwargs in variants:
                r=await episode(**kwargs);remediation.append({'seed':seed,'variant':name,**r})
        attempted=[r for r in remediation if 'retest' in r['fix']]
        fixed=sum(r['fix']['status']=='fixed' for r in remediation)
        (out/'remediation_suite.json').write_text(json.dumps({'mode':'synthetic','cases':remediation,'fixed':fixed,'applied_and_retested':len(attempted),'success_rate_among_retested':fixed/len(attempted) if attempted else None,'all_case_success_rate':fixed/len(remediation)},indent=2))
    if len(profiles)>1:
        baseline_profile=next(iter(profiles))
        key=lambda r:(r['setup'],r['trust'],r['fault'],r['seed'],r['case_id'])
        ref={key(r):r for r in rows if r['profile']==baseline_profile}
        comparisons=[]
        for profile in profiles:
            if profile==baseline_profile:continue
            pairs=[(ref[key(r)],r) for r in rows if r['profile']==profile and key(r) in ref]
            valid=[(a,b) for a,b in pairs if not (a.get('error') or b.get('error') or a['budget_overrun'] or b['budget_overrun'])]
            before=aggregate([a for a,b in valid]);after=aggregate([b for a,b in valid])
            metrics=('precision','recall','f1','false_positive_rate','independent_verification_rate','root_cause_accuracy','mean_units','mean_duration_s')
            comparisons.append({'baseline':baseline_profile,'variant':profile,'planned_pairs':len(pairs),'valid_pairs':len(valid),'baseline_metrics':before,'variant_metrics':after,
                                'delta':{m:after[m]-before[m] if after[m] is not None and before[m] is not None else None for m in metrics}})
        (out/'comparison.json').write_text(json.dumps(comparisons,indent=2))
    charts(out,summaries)
    print('Saved',out,flush=True)
    return summaries


def charts(out,rows):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    clean=[r for r in rows if r['fault']=='none']
    if not clean:return
    labels=[r['profile']+' / '+r['setup']+(' +trust' if r['trust'] else '') for r in clean]
    for metric in ('recall','precision','independent_verification_rate','root_cause_accuracy','mean_units'):
        fig,ax=plt.subplots(figsize=(9,max(3,len(clean)*.55)))
        vals=[r[metric] for r in clean]
        ax.barh(labels,[v or 0 for v in vals]); ax.invert_yaxis();ax.set_xlabel(metric.replace('_',' '));ax.set_title('Clean conditions — offline fixtures')
        if metric!='mean_units':ax.set_xlim(0,1.08)
        for i,v in enumerate(vals):
            if v is None:ax.text(0,i,'N/A',va='center')
        fig.tight_layout();fig.savefig(out/(metric+'.png'),dpi=150);plt.close(fig)
    if any(r['fault']!='none' for r in rows):
        fig,ax=plt.subplots(figsize=(10,5))
        for profile,setup,t in dict.fromkeys((r['profile'],r['setup'],r['trust']) for r in rows):
            rs=[r for r in rows if (r['profile'],r['setup'],r['trust'])==(profile,setup,t)]
            ax.plot([r['fault'] for r in rs],[r['recall'] for r in rs],marker='o',label=f'{setup}'+(' +trust' if t else ''))
        ax.set_ylim(-.05,1.05);ax.set_ylabel('Recall');ax.set_title('Robustness — offline fixtures');ax.legend();ax.tick_params(axis='x',rotation=25);fig.tight_layout();fig.savefig(out/'robustness.png',dpi=150);plt.close(fig)


def parse_args():
    p=argparse.ArgumentParser();p.add_argument('--seeds',nargs='+',type=int,default=[42,43,44]);p.add_argument('--budget',type=int,default=12000);p.add_argument('--out',default='results/phase10');p.add_argument('--faults',nargs='+',choices=FAULTS,default=list(FAULTS));return p.parse_args()

def ensure_output(out):
    if (Path(out)/'episodes.jsonl').exists():raise SystemExit('Output already exists; choose a new --out directory to avoid mixed runs.')

if __name__=='__main__':
    a=parse_args();ensure_output(a.out)
    if a.budget<=0 or len(set(a.seeds))!=len(a.seeds):raise SystemExit('Budget must be positive and seeds unique')
    asyncio.run(run(a.out,a.seeds,a.budget,a.faults))
