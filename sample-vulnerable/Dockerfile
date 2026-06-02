# Intentionally vulnerable Dockerfile for the container-scan demo.
# Old base image with known CVEs; runs as root; secret baked into the image.
FROM python:3.6-slim

# CWE-798: secret baked into an image layer.
ENV API_TOKEN="ghp_examplehardcodedtokenABCDEFGHIJKLMNOP1234"

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .

# CWE-250: container runs as root (no USER directive).
EXPOSE 5000
CMD ["python", "app.py"]
