FROM python:3.12-slim
WORKDIR /app
COPY vendor/auth51-client-python /opt/auth51-client
RUN pip install --no-cache-dir httpx pyjwt cryptography auth51-checksum /opt/auth51-client github-copilot-sdk
COPY demo.py /app/demo.py
ENV PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "/app/demo.py"]
