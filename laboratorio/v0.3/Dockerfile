FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssl tcpdump && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY generate_certs.py server.py client.py advanced_tests.py benchmark.py capture.py revocation_tests.py /app/
