# GATEKEEPER container image.
#
# Ships GATEKEEPER plus the real OSS scanners so the gate runs with live
# engines in CI. Without these the tool still runs offline against its bundled
# fixtures, but in a pipeline you want the real scanners.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# --- real scanners (optional but recommended in CI) ----------------------- #
#   semgrep   : SAST
#   pip-audit : SCA (Python deps)
#   checkov   : IaC
# gitleaks (secrets) and trivy (container) are installed as static binaries.
RUN pip install --no-cache-dir semgrep pip-audit checkov

# gitleaks
ARG GITLEAKS_VERSION=8.18.4
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -sSL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
       | tar -xz -C /usr/local/bin gitleaks \
    && rm -rf /var/lib/apt/lists/*

# trivy
RUN curl -sSfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
       | sh -s -- -b /usr/local/bin

# --- GATEKEEPER itself ---------------------------------------------------- #
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir -e .

# default: scan the mounted working tree
WORKDIR /scan
ENTRYPOINT ["gatekeeper"]
CMD ["scan", "/scan"]
