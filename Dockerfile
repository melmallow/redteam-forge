FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml .
COPY src/ src/
COPY evals/ evals/

RUN pip install --no-cache-dir .

CMD uvicorn redteam_forge.api:app --host 0.0.0.0 --port ${PORT:-8000}
