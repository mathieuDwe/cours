# syntax=docker/dockerfile:1
FROM python:3.12-slim AS runtime

RUN groupadd -r appuser && useradd -r -g appuser -d /app -s /sbin/nologin appuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=appuser:appuser . .

EXPOSE 8007

USER appuser

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8007"]
