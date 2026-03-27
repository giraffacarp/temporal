#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TEMPORAL_ADDR="localhost:7233"
TOKENS_DIR="$SCRIPT_DIR/tokens"

ADMIN_TOKEN=$(cat "$TOKENS_DIR/token-admin.jwt")
TEAM_A_TOKEN=$(cat "$TOKENS_DIR/token-team-a-user.jwt")
TEAM_B_TOKEN=$(cat "$TOKENS_DIR/token-team-b-user.jwt")
TEAM_A_READER_TOKEN=$(cat "$TOKENS_DIR/token-team-a-reader.jwt")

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
temporal operator namespace create --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN" -n team-a 2>&1 || true
temporal operator namespace create --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $ADMIN_TOKEN" -n team-b 2>&1 || true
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
echo "=== Test 3: team-a-user can describe team-a namespace ==="
check "team-a-user describes team-a" "allow" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $TEAM_A_TOKEN" -n team-a

echo ""
echo "=== Test 4: team-a-user CANNOT describe team-b namespace ==="
check "team-a-user describes team-b" "deny" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $TEAM_A_TOKEN" -n team-b

echo ""
echo "=== Test 5: team-b-user can describe team-b namespace ==="
check "team-b-user describes team-b" "allow" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $TEAM_B_TOKEN" -n team-b

echo ""
echo "=== Test 6: team-b-user CANNOT describe team-a namespace ==="
check "team-b-user describes team-a" "deny" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $TEAM_B_TOKEN" -n team-a

echo ""
echo "=== Test 7: team-a-reader can describe team-a (read-only) ==="
check "team-a-reader describes team-a" "allow" \
    temporal operator namespace describe --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $TEAM_A_READER_TOKEN" -n team-a

echo ""
echo "=== Test 8: team-a-reader CANNOT update team-a (write denied) ==="
check "team-a-reader updates team-a" "deny" \
    temporal operator namespace update --address "$TEMPORAL_ADDR" --grpc-meta "authorization=Bearer $TEAM_A_READER_TOKEN" -n team-a --description "should fail"

echo ""
echo "=== Test 9: Verify log path stripping ==="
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
        echo "$sample" | grep '/Users/\|/home/\|/root/' | head -3 | sed 's/^/    /'
        fail=$((fail + 1))
    else
        echo "PASS (paths are trimmed - no absolute local paths)"
        echo "    sample:"
        echo "$sample" | head -3 | sed 's/^/    /'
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
