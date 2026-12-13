FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN useradd --create-home --uid 10001 appuser

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --upgrade pip && pip install . \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8095

CMD ["uvicorn", "cra_gateway.api.main:app", "--host", "0.0.0.0", "--port", "8095"]
