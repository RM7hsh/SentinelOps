FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-client curl ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY pyproject.toml .
COPY sentinelops ./sentinelops
COPY tests ./tests
COPY deploy ./deploy
COPY docs/runbooks ./docs/runbooks

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir ".[dev]"

RUN useradd -u 1000 -m -s /bin/bash sentinel && \
    mkdir -p /app/data /app/secrets && chown -R sentinel:sentinel /app

USER sentinel
EXPOSE 8088

CMD ["python", "-m", "uvicorn", "sentinelops.api.app:app", "--host", "0.0.0.0", "--port", "8088"]
