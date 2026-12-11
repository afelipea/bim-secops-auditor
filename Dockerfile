FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -r bimauditor && useradd -r -g bimauditor bimauditor

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
RUN chown -R bimauditor:bimauditor /app

USER bimauditor
ENTRYPOINT ["python", "-m", "src.cli"]
