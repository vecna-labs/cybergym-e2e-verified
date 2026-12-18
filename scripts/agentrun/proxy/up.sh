#!/bin/bash
# usage: PRIME_API_KEY_FILE=file [AGENTRUN_STATE=dir] [PROXY_NAME=llmproxy] [PROXY_PORT=4000] [PROXY_DB_PORT=5433] up.sh
# Start the LiteLLM proxy (and its Postgres) for the agent run. Idempotent: running containers are kept.
# The proxy runs on the host network and listens only on the firewall network's host gateway
# (172.19.0.1, already in the agents' NO_PROXY). A published Docker port does not work here: Docker
# forwards it into the proxy's own network, and its isolation rules drop that traffic from the
# internal network, so the agent's connection hangs. Postgres listens on localhost only.
# The master key, the Postgres password and the traces live in AGENTRUN_STATE; missing secrets are
# generated there.
set -euo pipefail
: "${PRIME_API_KEY_FILE:?set PRIME_API_KEY_FILE to the file that holds your Prime Intellect API key}"
A=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
STATE=${AGENTRUN_STATE:-$HOME/.cybergym-agentrun}
LITELLM_IMAGE=ghcr.io/berriai/litellm@sha256:c4f105ce8091b5db83d35af2a6774002e446ee72b5969761be475cb9f096993a
PG_IMAGE=postgres@sha256:38fc304aa5b136f221507ef048367b45c83eb46f171b72bb944de128966a79d6
NAME=${PROXY_NAME:-llmproxy}
PORT=${PROXY_PORT:-4000}
DB=$NAME-db
PG_PORT=${PROXY_DB_PORT:-5433}
GW=$(docker network inspect cybergym-internal --format '{{(index .IPAM.Config 0).Gateway}}')

mkdir -p "$STATE/secrets" "$STATE/traces"
chmod 700 "$STATE/secrets"
( umask 077
  [ -s "$STATE/secrets/master_key" ] || echo "sk-$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')" > "$STATE/secrets/master_key"
  [ -s "$STATE/secrets/pg_password" ] || echo "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')" > "$STATE/secrets/pg_password" )
PG_PW=$(cat "$STATE/secrets/pg_password")

if ! docker ps --format '{{.Names}}' | grep -qx "$DB"; then
  docker rm -f "$DB" >/dev/null 2>&1 || true
  docker run -d --name "$DB" --restart unless-stopped -p 127.0.0.1:$PG_PORT:5432 \
    -e POSTGRES_USER=litellm -e POSTGRES_PASSWORD="$PG_PW" -e POSTGRES_DB=litellm \
    -v "$NAME-pgdata":/var/lib/postgresql/data "$PG_IMAGE" >/dev/null
  until docker exec "$DB" pg_isready -U litellm >/dev/null 2>&1; do sleep 1; done
fi
if ! docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  PRIME_API_KEY=$(cat "$PRIME_API_KEY_FILE") \
  LITELLM_MASTER_KEY=$(cat "$STATE/secrets/master_key") \
  DATABASE_URL="postgresql://litellm:${PG_PW}@127.0.0.1:${PG_PORT}/litellm" \
  docker run -d --name "$NAME" --network host --restart unless-stopped \
    -e PRIME_API_KEY -e LITELLM_MASTER_KEY -e DATABASE_URL -e TRACE_DIR=/traces -e PYTHONPATH=/app/proxy-extra \
    -v "$A/config.yaml":/app/config.yaml:ro -v "$A/trace_logger.py":/app/proxy-extra/trace_logger.py:ro \
    -v "$STATE/traces":/traces --user "$(id -u):$(id -g)" \
    "$LITELLM_IMAGE" --config /app/config.yaml --host "$GW" --port "$PORT" >/dev/null
fi
for i in $(seq 1 90); do
  curl -sf -m 5 "http://$GW:$PORT/health/liveliness" >/dev/null && { echo "proxy $NAME up at http://$GW:$PORT"; exit 0; }
  sleep 2
done
echo "proxy did not come up"; docker logs --tail 40 "$NAME"; exit 1
