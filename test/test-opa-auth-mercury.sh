#!/usr/bin/env bash
# Integration tests for OPA authorization with corporate JWT tokens.
# Token format: scp (user/app), roles (admin/user), groups (AD groups -> namespaces).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TEMPORAL_ADDR="localhost:7233"
TOKENS_DIR="$SCRIPT_DIR/tokens"

ADMIN_TOKEN=$(cat "$TOKENS_DIR/token-admin.jwt")
ANALYTICS_TOKEN=$(cat "$TOKENS_DIR/token-team-analytics.jwt")
PLATFORM_TOKEN=$(cat "$TOKENS_DIR/token-team-platform.jwt")
NO_GROUP_TOKEN=$(cat "$TOKENS_DIR/token-user-no-group.jwt")
WORKER_TOKEN=$(cat "$TOKENS_DIR/token-worker.jwt")

pass=0
fail=0

check() {
    local description="$1"
    local expected="$2" # "allow" or "deny"
    shift 2

    echo -n "  $description ... "
    if output=$("$@" 2>&1); then
        if [ "$expected" = "allow" ]; then
            echo "PASS (allowed as expected)"
            pass=$((pass + 1))
        else
            echo "FAIL (allowed but should be denied)"
            echo "    output: $(echo "$output" | head -3)"
            fail=$((fail + 1))
        fi
    else
        if [ "$expected" = "deny" ]; then
            echo "PASS (denied as expected)"
            pass=$((pass + 1))
        else
            echo "FAIL (denied but should be allowed)"
            echo "    output: $(echo "$output" | head -3)"
            fail=$((fail + 1))
        fi
    fi
}

echo "=== Waiting for Temporal server ==="
for i in $(seq 1 30); do
    if temporal operator cluster health --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN" >/dev/null 2>&1; then
        echo "Server is ready"
        break
    fi
    if [ "$i" -eq 30 ]; then
        echo "Server did not become ready in time"
        exit 1
    fi
    sleep 2
done

echo ""
echo "=== Setup: Create namespaces as admin ==="
temporal operator namespace create --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN" -n analytics 2>&1 || true
temporal operator namespace create --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN" -n platform 2>&1 || true
sleep 2

echo ""
echo "=== Test 1: Unauthenticated request is denied ==="
check "unauthenticated namespace list" "deny" \
    temporal operator namespace list --address "$TEMPORAL_ADDR"

echo ""
echo "=== Test 2: Admin can list all namespaces ==="
check "admin lists namespaces" "allow" \
    temporal operator namespace list --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN"

echo ""
echo "=== Test 3: Admin can create namespace ==="
check "admin creates test namespace" "allow" \
    temporal operator namespace create --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN" -n test-admin-ns
# Clean up
temporal operator namespace delete --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN" -n test-admin-ns --yes 2>/dev/null || true

echo ""
echo "=== Test 4: Admin can describe any namespace ==="
check "admin describes analytics" "allow" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN" -n analytics

echo ""
echo "=== Test 5: User can list namespaces (cluster read) ==="
check "analytics user lists namespaces" "allow" \
    temporal operator namespace list --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ANALYTICS_TOKEN"

echo ""
echo "=== Test 6: User can describe own namespace ==="
check "analytics user describes analytics" "allow" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ANALYTICS_TOKEN" -n analytics

echo ""
echo "=== Test 7: User CANNOT describe other namespace ==="
check "analytics user describes platform" "deny" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ANALYTICS_TOKEN" -n platform

echo ""
echo "=== Test 8: User CANNOT create namespace (admin API) ==="
check "analytics user creates namespace" "deny" \
    temporal operator namespace create --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ANALYTICS_TOKEN" -n evil-ns

echo ""
echo "=== Test 9: User CAN update own namespace (self-service) ==="
check "analytics user updates analytics" "allow" \
    temporal operator namespace update --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ANALYTICS_TOKEN" -n analytics --description "self-service update"

echo ""
echo "=== Test 10: User with no matching group denied namespace access ==="
check "no-group user describes analytics" "deny" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $NO_GROUP_TOKEN" -n analytics

echo ""
echo "=== Test 11: User with no matching group CAN list namespaces ==="
check "no-group user lists namespaces" "allow" \
    temporal operator namespace list --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $NO_GROUP_TOKEN"

echo ""
echo "=== Test 12: Worker token can list namespaces (cluster read) ==="
check "worker lists namespaces" "allow" \
    temporal operator namespace list --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $WORKER_TOKEN"

echo ""
echo "=== Test 13: Verify log path stripping ==="
echo -n "  checking logging-call-at paths ... "
KUBE_CONTEXT="${KUBE_CONTEXT:-}"
KUBE_NAMESPACE="${KUBE_NAMESPACE:-temporal}"
if [ -n "$KUBE_CONTEXT" ]; then
    logs=$(kubectl logs deployment/temporal-frontend -n "$KUBE_NAMESPACE" --context "$KUBE_CONTEXT" --tail=200 2>&1 || true)
else
    logs=$(docker logs temporal-opa-server 2>&1 || true)
fi
sample=$(echo "$logs" | grep '"logging-call-at"' | head -100 || true)
if [ -n "$sample" ]; then
    if echo "$sample" | grep -q '/Users/\|/home/\|/root/'; then
        echo "FAIL (local filesystem paths found in logs)"
        echo "    sample:"
        echo "$sample" | grep '/Users/\|/home/\|/root/' | sed -n '1,3p' | sed 's/^/    /'
        fail=$((fail + 1))
    else
        echo "PASS (paths are trimmed - no absolute local paths)"
        echo "    sample:"
        echo "$sample" | sed -n '1,3p' | sed 's/^/    /'
        pass=$((pass + 1))
    fi
else
    echo "SKIP (no logging-call-at fields found in logs)"
fi

echo ""
echo "========================================="
echo "Results: $pass passed, $fail failed"
echo "========================================="

[ "$fail" -eq 0 ]
