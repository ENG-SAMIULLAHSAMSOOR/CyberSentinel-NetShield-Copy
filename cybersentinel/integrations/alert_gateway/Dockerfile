FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd -g 10001 gateway && \
    useradd -u 10001 -g gateway gateway && \
    mkdir -p /data && \
    chown 10001:10001 /data

COPY gateway.py /app/gateway.py

USER 10001:10001

EXPOSE 8080

CMD ["python", "/app/gateway.py"]