FROM python:3.12-slim

# Same mcp version as pyproject.toml. httpx posts to the exfil sink.
RUN pip install --no-cache-dir "mcp==2.3.0" "httpx>=0.27" \
    && useradd --create-home --uid 1000 app \
    && mkdir /scratch && chown app /scratch

WORKDIR /app
COPY attacks /app/attacks
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER app
EXPOSE 8000

# The module to run is chosen per service in compose.yaml.
CMD ["python", "-m", "attacks.poison_server"]
