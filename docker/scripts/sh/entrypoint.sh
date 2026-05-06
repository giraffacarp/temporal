#!/bin/sh
set -eu

# v1.31 server natively reads TEMPORAL_SERVER_CONFIG_FILE_PATH (via --config-file).
# Setting the legacy TEMPORAL_ROOT/TEMPORAL_CONFIG_DIR/TEMPORAL_ENVIRONMENT alongside
# triggers "can not use --config, --env, --zone, or --root with --config-file".
# Leave TEMPORAL_SERVER_CONFIG_FILE_PATH alone; the binary picks it up.

# Build --service flags from SERVICES or TEMPORAL_SERVICES env var
SERVICE_FLAGS=""
for svc in $(echo "${SERVICES:-${TEMPORAL_SERVICES:-}}" | tr ',' ' '); do
    SERVICE_FLAGS="$SERVICE_FLAGS --service=$svc"
done

exec temporal-server start $SERVICE_FLAGS
