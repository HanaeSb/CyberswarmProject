"""Paired, local Ollama comparison on fictional evidence; no live tools."""
import argparse
import asyncio
from run_phase10 import run,ensure_output
from core.evaluation import FAULTS

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--baseline',default='qwen2.5:7b');p.add_argument('--security-model',required=True,help='Exact name from ollama list');p.add_argument('--role',choices=['validator','scout'],default='validator');p.add_argument('--seeds',nargs='+',type=int,default=[42,43,44]);p.add_argument('--budget',type=int,default=12000);p.add_argument('--cases',nargs='+',choices=[f'{i:02}' for i in range(1,11)]);p.add_argument('--faults',nargs='+',choices=FAULTS,default=['none']);p.add_argument('--out',default='results/phase11');a=p.parse_args()
    if a.baseline==a.security_model or a.budget<=0 or len(set(a.seeds))!=len(a.seeds):p.error('Use distinct models, positive budget, unique seeds')
    ensure_output(a.out)
    base={role:a.baseline for role in ('single','scout','validator')};mixed={**base,a.role:a.security_model}
    asyncio.run(run(a.out,a.seeds,a.budget,a.faults,configs=[('dynamic',True)],profiles={'baseline':base,'security_'+a.role:mixed},cases=a.cases))
