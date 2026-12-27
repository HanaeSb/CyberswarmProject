#!/bin/bash
# The agents may only attack "localhost" (old/scope.json). Inside this container the lab
# apps are other containers, so each one is forwarded to the localhost port it has on
# your computer. The code and the scope rules stay exactly the same.
set -e

forward() { socat "TCP-LISTEN:$1,bind=127.0.0.1,fork,reuseaddr" "TCP:$2" 2>/dev/null & }
forward 3000  juiceshop:3000
forward 8080  webgoat:8080
forward 8081  dvwa:80
forward 11434 "${OLLAMA_ADDRESS:-host.docker.internal:11434}"

# Real runs wait until the 3 apps answer (WebGoat needs about a minute to start)
case " $* " in
  *" --fake "*|*run_trust.py*|*run_experiment.py*|*run_robustness.py*|*unittest*|*" --table "*) ;;
  *.py*)
    for url in http://localhost:3000 http://localhost:8081/login.php http://localhost:8080/WebGoat/login; do
      echo "[docker] waiting for $url"
      for _ in $(seq 60); do
        python -c "import requests,sys; sys.exit(requests.get('$url', timeout=5).status_code >= 500)" 2>/dev/null && break
        sleep 3
      done
    done ;;
esac
exec "$@"
