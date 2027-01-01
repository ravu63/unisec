# Every download is fixed to an exact copy: a name such as 3.12-slim can point to something else tomorrow. To raise: docs/publishing.md
FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb AS nuclei
FROM zricethezav/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM ghcr.io/google/osv-scanner:v2.8.1@sha256:d643fe87a1690564aad3675d994a2b602b03ac8284f54ee832b2222d0c0c2612 AS osv
FROM ghcr.io/astral-sh/uv:0.13.7@sha256:96f40d3904aad8d0bd010539001d36c8e2188b981e1334471a90c4a1d93bb490 AS uv

FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
# The published images are built with NMAP= (empty). Nmap's licence does not allow passing it on inside a program under MIT.
ARG NMAP=nmap
RUN --mount=type=cache,target=/var/lib/apt/lists \
    apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git $NMAP \
 && useradd --uid 10001 --no-create-home --home-dir /tmp unisec

COPY --from=uv /uv /usr/local/bin/uv
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=osv /osv-scanner /usr/local/bin/osv-scanner
RUN git clone --quiet --depth 1 --branch v10.5.5 https://github.com/projectdiscovery/nuclei-templates /opt/nuclei-templates \
 && test "$(git -C /opt/nuclei-templates rev-parse HEAD)" = 7d56adf81c64cc2473d828efbbf728b926667db1

# Own environments: their pinned dependencies conflict with ours. PATH is set because their scripts look for
# "python" and helper programs there.
COPY locks /tmp/locks
RUN for n in semgrep checkov; do \
      uv venv --quiet "/opt/$n" \
      && uv pip install --no-cache --require-hashes --python "/opt/$n/bin/python" -r "/tmp/locks/$n.txt" \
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
