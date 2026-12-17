# Image for the lab and its evaluation. Everything runs as an unprivileged
# user, on synthetic data. See docker-compose.yml for the network isolation.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY lab ./lab
COPY eval ./eval
COPY policies ./policies
COPY tests ./tests
COPY demo ./demo

RUN pip install --no-cache-dir -e ".[dev]" \
    && useradd --create-home lab \
    && chown -R lab:lab /app

USER lab

CMD ["python", "-m", "eval.run", "all", "--check"]
