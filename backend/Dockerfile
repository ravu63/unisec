FROM projectdiscovery/nuclei:v3.11.1 AS nuclei
FROM zricethezav/gitleaks:v8.30.1 AS gitleaks
FROM ghcr.io/google/osv-scanner:v2.8.1 AS osv

FROM python:3.12-slim
RUN --mount=type=cache,target=/var/lib/apt/lists \
    apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git nmap \
 && pip install --no-cache-dir uv==0.13.7 \
 && useradd --uid 10001 --no-create-home --home-dir /tmp unisec

COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
RUN git clone --quiet --depth 1 --branch v10.5.5 https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates

# Own environments: their pinned dependencies conflict with ours. PATH is set because their scripts look for
# "python" and helper programs there.
RUN for t in semgrep==1.190.0 checkov==3.4.20; do \
      n="${t%%=*}" \
      && uv venv --quiet "/opt/$n" \
      && uv pip install --no-cache --python "/opt/$n/bin/python" "$t" \
      && printf '#!/bin/sh\nPATH="/opt/%s/bin:$PATH" exec "/opt/%s/bin/%s" "$@"\n' "$n" "$n" "$n" > "/usr/local/bin/$n" \
      && chmod 755 "/usr/local/bin/$n" || exit 1; \
    done

WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project --no-cache
COPY unisec ./unisec
RUN uv sync --frozen --no-dev --no-editable --no-cache

# Scanners write settings and caches to HOME; the compose file keeps everything except /tmp read-only.
ENV PATH="/app/.venv/bin:$PATH" HOME=/tmp NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001
EXPOSE 8000
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/health', timeout=4)"]
CMD ["uvicorn", "unisec.api:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
