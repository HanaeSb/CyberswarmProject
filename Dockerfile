# The agents (recon, web, network, vulnerability, validator, coordinator...) and their
# tools (nmap, sqlmap) in one image. The LLM stays outside: Ollama on your computer.
FROM ubuntu:24.04

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-venv git nmap socat ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# sqlmap at a fixed version, so that every machine runs the same scans
RUN git clone --depth 1 --branch 1.10.12 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap

WORKDIR /app
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH" PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
# old/tools.py looks for sqlmap here (the folder itself is not on GitHub)
RUN rm -rf old/tools/sqlmap && ln -s /opt/sqlmap old/tools/sqlmap \
    && sed 's/\r$//' docker/entrypoint.sh > /usr/local/bin/entrypoint.sh \
    && chmod +x /usr/local/bin/entrypoint.sh

ENTRYPOINT ["entrypoint.sh"]
CMD ["python", "run_compare.py", "--fake"]
