FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY examples ./examples
RUN pip install --no-cache-dir . \
    && useradd --uid 1000 --no-create-home app \
    && install --directory --owner app --mode 700 /data

USER app
ENV PYTHONUNBUFFERED=1 HOST=0.0.0.0 PORT=8000 STATE_FILE=/data/oauth.json
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=1s \
    CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.environ['PORT'] + '/health', timeout=3)"
CMD ["python", "examples/dice_server.py"]
