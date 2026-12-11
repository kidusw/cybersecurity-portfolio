# syntax=docker/dockerfile:1

# PacketScope container image: Python 3.12 slim, the locked dependencies
# installed with hash checking, running as an unprivileged user. It reads
# capture files only: no network access or capabilities are needed.
#
#   docker build -t packetscope .
#   docker run --rm --network none -v "$PWD:/data:ro" packetscope analyze /data/capture.pcap
#   docker run --rm --network none -v "$PWD:/data:ro" -v "$PWD/reports:/reports" packetscope \
#     analyze /data/capture.pcap --html /reports/report.html

# --- build ---------------------------------------------------------------
FROM python:3.12-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.12.1 /uv /usr/local/bin/uv
WORKDIR /src
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
# The wheel, plus the exact runtime dependency versions and hashes from uv.lock.
RUN uv build --wheel --out-dir /dist \
 && uv export --frozen --no-dev --no-emit-project --format requirements-txt -o /dist/requirements.txt

# --- run -----------------------------------------------------------------
FROM python:3.12-slim
COPY --from=build /dist /tmp/dist
RUN pip install --no-cache-dir --require-hashes -r /tmp/dist/requirements.txt \
 && pip install --no-cache-dir --no-deps /tmp/dist/*.whl \
 && rm -rf /tmp/dist \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin packetscope
USER 10001:10001
WORKDIR /data
ENTRYPOINT ["packetscope"]
CMD ["--help"]
