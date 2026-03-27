#!/bin/sh
set -eu

# Compat shim: translate TEMPORAL_SERVER_CONFIG_FILE_PATH (v1.30+ chart) into
# TEMPORAL_ROOT + TEMPORAL_CONFIG_DIR + TEMPORAL_ENVIRONMENT (v1.29 server).
if [ -n "${TEMPORAL_SERVER_CONFIG_FILE_PATH:-}" ]; then
    config_dir=$(dirname "$TEMPORAL_SERVER_CONFIG_FILE_PATH")
    config_file=$(basename "$TEMPORAL_SERVER_CONFIG_FILE_PATH" .yaml)
    export TEMPORAL_ROOT=""
    export TEMPORAL_CONFIG_DIR="$config_dir"
    export TEMPORAL_ENVIRONMENT="$config_file"
fi

# Build --service flags from SERVICES or TEMPORAL_SERVICES env var
SERVICE_FLAGS=""
for svc in $(echo "${SERVICES:-${TEMPORAL_SERVICES:-}}" | tr ',' ' '); do
    SERVICE_FLAGS="$SERVICE_FLAGS --service=$svc"
done

exec temporal-server start $SERVICE_FLAGS
