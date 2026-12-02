# syntax=docker/dockerfile:1

# Fermentanyl runs from a slim Python image. Optional extras are opt-in at build
# time, for example:
#
#   docker build -t fermentanyl .
#   docker build -t fermentanyl --build-arg FERMENTANYL_EXTRAS=fast,lattice .
#
# The default image installs only the required dependencies and the corpus, so
# `docker run --rm fermentanyl corpus` works out of the box.

ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim AS base

ARG FERMENTANYL_EXTRAS=""
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /opt/fermentanyl

# Copy only what the build needs first so dependency layers cache well.
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY scripts ./scripts
COPY corpus ./corpus

RUN python -m pip install --upgrade pip \
    && if [ -n "$FERMENTANYL_EXTRAS" ]; then \
         python -m pip install ".[${FERMENTANYL_EXTRAS}]"; \
       else \
         python -m pip install .; \
       fi \
    && useradd --create-home --uid 10001 fermentanyl \
    && chown -R fermentanyl:fermentanyl /opt/fermentanyl

USER fermentanyl

# `ferm` is the console script installed by the package.
ENTRYPOINT ["ferm"]
CMD ["--help"]
