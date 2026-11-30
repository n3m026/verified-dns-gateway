# One-shot deployer for the LOCAL compose stack (see deploy.sh header). Build context: repo root.
FROM ghcr.io/foundry-rs/foundry:v1.10.1@sha256:477ed6a2574fcec250633915433201994a92dc7476697cda02adf684d9b42092

USER root
RUN mkdir -p /app /shared && chown foundry:foundry /app /shared
USER foundry
WORKDIR /app

COPY --chown=foundry:foundry foundry.toml remappings.txt ./
COPY --chown=foundry:foundry lib ./lib
COPY --chown=foundry:foundry src ./src
COPY --chown=foundry:foundry script ./script
COPY --chown=foundry:foundry docker/deployer/deploy.sh ./deploy.sh

# Compile at build time so `docker compose up` does not download solc at runtime.
RUN forge build --skip test

ENTRYPOINT ["/bin/sh", "/app/deploy.sh"]
