"""Read-only Phase 12 API. No tool execution, arbitrary paths, or private truth files."""
import json
import mimetypes
import os
import re
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

mimetypes.add_type('text/javascript','.js')
mimetypes.add_type('text/css','.css')
STATIC=Path(__file__).resolve().parent/'static'
RUN_ID=re.compile(r'^[a-f0-9]{32}$')
NAME=re.compile(r'^phase(?:10|11)[A-Za-z0-9_-]*$')
MAX_BYTES=16*1024*1024


def read_json(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_BYTES:
        return None
    try:
        return json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def create_app(results=None):
    root=Path(results or os.getenv('CYBERSWARM_RESULTS','results')).resolve()
    app=FastAPI(title='CyberSwarmBench Observatory',docs_url=None,redoc_url=None,openapi_url=None)
    app.add_middleware(TrustedHostMiddleware,allowed_hosts=['localhost','127.0.0.1','testserver','dashboard'])
    app.mount('/static',StaticFiles(directory=STATIC),name='static')

    @app.middleware('http')
    async def headers(request,call_next):
        response=await call_next(request)
        response.headers['Cache-Control']='no-store'
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['X-Frame-Options']='DENY'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['Content-Security-Policy']="default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        return response

    @app.get('/')
    def home(): return FileResponse(STATIC/'index.html')

    @app.get('/api/health')
    def health(): return {'status':'ok','service':'dashboard','access':'read-only'}

    @app.get('/api/runs')
    def runs():
        entries=[]
        directory=root/'dashboard'
        if directory.is_symlink():return entries
        for path in sorted(directory.glob('*.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:100]:
            if not RUN_ID.fullmatch(path.stem):continue
            d=read_json(path)
            if isinstance(d,dict) and d.get('id')==path.stem:
                entries.append({k:d.get(k) for k in ('id','title','status','mode','created','updated','metadata')})
        return entries

    @app.get('/api/runs/{run_id}')
    def run(run_id:str):
        if not RUN_ID.fullmatch(run_id) or (root/'dashboard').is_symlink():raise HTTPException(404)
        data=read_json(root/'dashboard'/f'{run_id}.json')
        if not isinstance(data,dict) or data.get('id')!=run_id:raise HTTPException(404)
        return data

    @app.get('/api/benchmarks')
    def benchmarks():
        items=[]
        for d in sorted(root.glob('phase1*')):
            if d.is_symlink() or not d.is_dir() or not NAME.fullmatch(d.name):continue
            manifest=read_json(d/'manifest.json'); summary=read_json(d/'summary.json')
            if isinstance(manifest,dict) and isinstance(summary,list):
                items.append({'name':d.name,'mode':manifest.get('mode'),'budget_unit':manifest.get('budget_unit'),'conditions':len(summary)})
        return items

    @app.get('/api/benchmarks/{name}')
    def benchmark(name:str):
        d=root/name
        if not NAME.fullmatch(name) or d.is_symlink():raise HTTPException(404)
        manifest=read_json(d/'manifest.json');summary=read_json(d/'summary.json')
        if not isinstance(manifest,dict) or not isinstance(summary,list):raise HTTPException(404)
        return {'manifest':manifest,'summary':summary,'comparison':read_json(d/'comparison.json')}

    return app

app=create_app()
