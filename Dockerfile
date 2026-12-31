# ExaGuard in a container: analyse captured evidence bundles anywhere Docker
# runs, without installing Python on the host.
#
#   docker build -t exaguard .
#   docker run --rm exaguard scan --demo --no-ai
#   docker run --rm -v "$PWD/exacel01-bundle:/bundle:ro" -v "$PWD/out:/out" \
#       exaguard scan --bundle /bundle -f html -o /out/report.html
#
# For the local LLM advisor, point it at Ollama on the host:
#   docker run --rm --add-host=host.docker.internal:host-gateway ... \
#       exaguard scan --bundle /bundle --ai-backend ollama --ai-url http://host.docker.internal:11434
#
# Live scans (`exaguard collect`) belong on the rack itself - use
# collectors/exaguard-collect.sh there - not in a container.
FROM python:3.12-slim

LABEL org.opencontainers.image.title="exaguard" \
      org.opencontainers.image.description="Oracle Exadata security assessment with a local LLM advisor" \
      org.opencontainers.image.source="https://github.com/Mangesh-Bhattacharya/exaguard-oracle" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY exaguard ./exaguard
RUN pip install . && rm -rf /src

# Evidence bundles are sensitive; never run the analysis as root.
RUN useradd --create-home --uid 10001 exaguard
USER exaguard
WORKDIR /home/exaguard

ENTRYPOINT ["exaguard"]
CMD ["--help"]
