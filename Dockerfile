FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN useradd -m -u 1000 ctiuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY config.yml ./config.yml
COPY entrypoint.sh ./entrypoint.sh
RUN chmod +x entrypoint.sh

RUN mkdir -p /data /output && \
    chown -R ctiuser:ctiuser /app /data /output

USER ctiuser

VOLUME ["/data", "/output"]

ENTRYPOINT ["./entrypoint.sh"]
CMD ["--config", "config.yml"]
