FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AGENTGATE_DB_PATH=/app/data/agentgate.db

WORKDIR /app

COPY pyproject.toml README.md config.yaml ./
COPY agentgate ./agentgate
COPY migrations ./migrations

RUN pip install --no-cache-dir .

RUN useradd --uid 10001 --create-home agentgate \
    && mkdir -p /app/data \
    && chown -R agentgate /app
USER agentgate

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"

CMD ["uvicorn", "agentgate.api:app", "--host", "0.0.0.0", "--port", "8000"]
