"""Phase 5 local preflight; only checks loopback services, never scans a target."""
import json
from pathlib import Path
from urllib.request import build_opener, HTTPRedirectHandler, ProxyHandler


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


opener = build_opener(ProxyHandler({}), NoRedirect())


def check(url, read_json=False):
    try:
        with opener.open(url, timeout=5) as response:
            return True, json.load(response) if read_json else response.status
    except Exception as exc:
        return False, str(exc)


def main():
    app_ok, app = check('http://localhost:3000/')
    ollama_ok, ollama = check('http://localhost:11434/api/tags', True)
    models = [m.get('name') for m in ollama.get('models', [])] if ollama_ok else []
    model_ok = 'qwen2.5:7b' in models
    runner_ok = Path('run_experiment.py').is_file()
    print('Juice Shop:', 'OK' if app_ok else 'FAILED', app)
    print('Ollama:', 'OK' if ollama_ok else 'FAILED', models if ollama_ok else ollama)
    print('qwen2.5:7b:', 'OK' if model_ok else 'MISSING')
    print('run_experiment.py:', 'OK' if runner_ok else 'NOT FOUND in current directory')
    print('Next: python run_experiment.py --help' if runner_ok else 'Locate the existing experiment runner.')
    return 0 if all((app_ok, ollama_ok, model_ok, runner_ok)) else 1


if __name__ == '__main__':
    raise SystemExit(main())
