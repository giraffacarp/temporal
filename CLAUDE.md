# Temporal Server - Mercury Fork

## Building a new temporal-server image

When asked to build a new image for a given upstream version (e.g. `v1.31.0`):

### 1. Create branch from upstream tag
If a `.1` patch exists with CVE fixes (e.g. `v1.29.4.1`), prefer that as the base. Otherwise use the plain tag:
```
git checkout -b mercury/v<VERSION> v<VERSION>.1  # or v<VERSION> if no .1 exists
```

### 2. Cherry-pick mercury patches (in order)
1. `fbf3a644a` — **feat: add OPA authorizer and mapper** (resolve go.mod conflicts by keeping HEAD, then add `github.com/open-policy-agent/opa` dependency, then `go mod tidy`. Move `docker/build/temporal/schema` out of repo root temporarily if `go mod tidy` fails due to stale schema files. Frontend `fx.go` / `workflow_handler.go` may also conflict on function-signature parameters — keep BOTH the upstream additions and `authorizer authorization.Authorizer`.)
2. `a7770910c` — **fix: update tdbg to use tablewriter v1.1.0 API** (needed because go mod tidy pulls tablewriter v1.1.0 which has a different API)
3. `05ba01e19` — **feat: add build/test infrastructure** (Taskfile, Dockerfile, entrypoint, k8s manifests, generic OPA test suite). The `docker/targets/server.Dockerfile` will conflict — take the mercury (`dhi.io/debian-base:trixie`) side.
4. `6fd79c613` — **docs: add mercury OPA policy + corporate-JWT test infra** (CLAUDE.md, Makefile -trimpath, mercury rego policy + 36-test suite, mercury token generator, mercury minikube values). `common/authorization/interceptor.go` may conflict — keep HEAD's 2-value `return nil, errUnauthorized` form.

### 3. Build and test with Taskfile
The full pipeline is automated via `task` (go-task):
```
task                    # full pipeline: build → unit test → minikube deploy → integration test
task build              # build binary + Docker image only
task test:unit          # run OPA authorization unit tests only
task test:integration   # run OPA integration tests against minikube
task clean              # delete minikube cluster
```

### 4. Manual build (if not using Taskfile)
```
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 make temporal-server
mkdir -p docker/build/amd64
cp temporal-server docker/build/amd64/temporal-server
docker buildx build --no-cache --platform linux/amd64 \
  -f docker/targets/server.Dockerfile \
  -t <REGISTRY>/temporal-server:<VERSION> --load docker/
```

### 5. Push
```
docker push <REGISTRY>/temporal-server:<VERSION>
```
Note: image tags in `docker push` may use either `v1.31.0` (matching the git tag, as in `Taskfile.yml`'s `SERVER_TAG`) or `1.31.0` (no `v` prefix). The k8s values files (`k8s/minikube-values*.yaml`) currently use `v1.31.0`. Stay consistent with whichever the registry expects per environment.

## Key details

- **Registry**: `oci.dev.registry.nimbusplane.io/mercury/oci-images/temporal-server`
- **Base image**: `dhi.io/debian-base:trixie` (hardened Debian, no Alpine)
- **User**: `temporal` (uid 1000, gid 1000), matching `dhi.io/temporalio-server` convention
- **Build tags**: `-tags disable_grpc_modules` (saves ~16MB, uses REST instead of gRPC for cloud storage)
- **`-trimpath`** is configured in `Makefile` — strips `/Users/...` paths from `logging-call-at` fields in logs
- **OPA auth** requires `internal-frontend` service to be enabled so internal workers don't go through the auth'd frontend
- **Entrypoint compat shim**: `docker/scripts/sh/entrypoint.sh` translates `TEMPORAL_SERVER_CONFIG_FILE_PATH` (v1.30+ Helm chart) into `TEMPORAL_ROOT`/`TEMPORAL_CONFIG_DIR`/`TEMPORAL_ENVIRONMENT` (v1.29 server), and converts `SERVICES` env var to `--service` flags

## OPA authorization — corporate JWT (mercury deployment)

### Token format
Corporate tokens (Azure AD / Entra ID) use these claims:
- `roles`: array, `["admin"]` or `["user"]` — admin = cluster-wide, user = namespace-scoped
- `groups`: array, AD groups like `"LS-A2-LIEC-Z0-AP-<TeamName>-TeamMember"` — regex-extracted and lowercased to derive namespace prefix
- `scp`: string, `"access_as_user"` or `"access_as_application"` — not used by OPA policy currently

ID tokens (via `useIdTokenAsBearer`) do NOT have `scp`. The policy checks `roles` presence, not `scp`.

### How it works
1. **JWT validation**: Frontend fetches JWKS from Azure AD (`keySourceURIs`), validates token signature and expiry
2. **Claim extraction**: OPA claim mapper extracts `roles`, `groups`, `scp` into `input.caller.extensions` (configured via `opa.jwtClaimNames`)
3. **OPA evaluation**: Policy checks roles, extracts namespace from groups via regex, does prefix matching
4. **Internal workers**: Connect via internal-frontend which uses `NoopClaimMapper` (returns `system_role: "admin"`). Policy allows `system_role == "admin"` for all APIs.
5. **ListNamespaces filtering**: Temporal's `namespace_handler.go` already filters `ListNamespaces` results by calling `Authorize` per namespace — users only see namespaces they can `DescribeNamespace` on

### Permission matrix

| Role | Action | Allowed |
|------|--------|---------|
| Internal workers (system_role=admin) | Everything | Yes |
| Admin (roles=["admin"]) | Everything | Yes |
| User on own namespace (prefix match) | Read/write workflows | Yes |
| User on own namespace | Create sub-namespace | Yes |
| User on own namespace | Update namespace config | Yes |
| User on own namespace | Delete/deprecate namespace | No |
| User on other namespace | Anything | No |
| Any authenticated | Cluster reads (ListNamespaces, GetClusterInfo) | Yes |
| Any authenticated | List/get Nexus endpoints | Yes |
| Any authenticated | Create/update/delete Nexus endpoints | No |
| Unauthenticated | Health checks only | Yes |

### Namespace prefix matching
Group `LS-A2-LIEC-Z0-AP-Analytics-TeamMember` grants access to:
- `analytics` (exact match)
- `analytics-project1` (prefix + dash separator)
- `analytics-staging-v2` (prefix + dash separator)
- NOT `analyticsx` (no dash separator)

The regex is configurable at the top of the policy file.

### Critical Helm chart config
The `opa:` block MUST be under `config.authorization` in the values — env vars like `TEMPORAL_OPA_POLICY_DIR` and `TEMPORAL_OPA_JWT_CLAIM_NAMES` do NOT work (the Helm chart generates config from values YAML, not env vars):
```yaml
server:
  config:
    authorization:
      authorizer: opa
      claimMapper: opa
      jwtKeyProvider:
        keySourceURIs:
          - https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys
        refreshInterval: "10m"
      opa:
        policyDir: /etc/temporal/opa
        jwtClaimNames:
          - groups
          - roles
          - scp
```

### HTTP API port (7243) does not forward auth headers
The frontend's HTTP API gateway (port 7243) drops the `authorization` header via its `IncomingHeaderMatcher`. The gRPC port (7233) works fine. To fix HTTP API, add `httpAdditionalForwardedHeaders: ["authorization"]` to the frontend RPC config — but the Helm chart doesn't expose this, requiring a chart template patch.

### Temporal UI SSO config
The UI sends tokens via `authorization-extras` header. Required web pod env vars:
- `TEMPORAL_AUTH_ENABLED=true`
- `TEMPORAL_AUTH_PROVIDER_URL=https://login.microsoftonline.com/<tenant-id>/v2.0`
- `TEMPORAL_AUTH_CLIENT_ID` / `TEMPORAL_AUTH_CLIENT_SECRET`
- `TEMPORAL_AUTH_CALLBACK_URL=https://<host>/auth/sso/callback`
- `TEMPORAL_AUTH_SCOPES=openid profile email api://<appregistration>/access_as_user`
- `TEMPORAL_FORWARD_HEADERS=authorization,authorization-extras`
- `TEMPORAL_DEFAULT_NAMESPACE=""` (empty = show namespace picker instead of defaulting to `default`)

### Separate databases required
Temporal requires two PostgreSQL databases: `temporal` (execution data) and `temporal_visibility` (search/list queries). Using a single database causes `executions_visibility` table not found errors.

## Helm chart

- **Chart**: `temporal/temporal` v1.2.0
- **Internal-frontend**: enabled via `server.internal-frontend.enabled: true` (NOT `server.services.internal-frontend.enabled`)
- **Admin-tools image**: `oci.dev.registry.nimbusplane.io/mercury/oci-images/temporal-admin-tools:1.31.0` (mirrored from Docker Hub `temporalio/admin-tools:1.31.0` via `crane copy`, not custom-built — Chainguard's `dhi.io/temporalio-admin-tools` does not yet publish 1.30/1.31 tags as of 2026-05. We mirror the upstream because the chart's schema-migration Job runs schema files baked into this image and v1.31 server requires schema version 1.19, which only ships in `temporalio/admin-tools:1.31.0`. `dhi.io` 1.29 ships schema 1.18 and crashes the server with "Expected version: 1.19 cannot be greater than Actual version: 1.18".)
- **UI image**: `dhi.io/temporalio-ui:2.48` (upstream)
- **Minikube values**: `k8s/minikube-values.yaml` (default), `k8s/minikube-values-mercury.yaml` (corporate JWT)

## Test infrastructure

### Default tests (generic OPA)
- **OPA policy**: `test/opa/policy.rego`
- **Token generator**: `test/generate-test-tokens/main.go` — generates JWKS + JWT tokens for admin, team-a, team-b, team-a-reader
- **Integration tests**: `test/test-opa-auth.sh` — 9 tests covering unauthenticated denial, admin access, team isolation, read-only enforcement, log path stripping

### Mercury tests (corporate JWT)
- **OPA policy**: `test/opa/policy-mercury.rego` — corporate token format with configurable group regex, prefix namespace matching, self-service namespace creation/update, Nexus read access
- **OPA unit tests**: `test/opa/policy-mercury_test.rego` — 36 tests covering admin, user, worker, namespace isolation, prefix matching, self-service namespace CRUD, Nexus access, no-role denial
- **Token generator**: `test/generate-mercury-tokens/main.go` — generates tokens with scp/roles/groups claims
- **Integration tests**: `test/test-opa-auth-mercury.sh` — 13 tests for corporate token scenarios
- **Run OPA tests**: `opa test test/opa/policy-mercury.rego test/opa/policy-mercury_test.rego -v`

### Shared infrastructure
- **JWKS server**: `k8s/jwks-server.yaml` — nginx pod serving JWKS for JWT validation in minikube
- **PostgreSQL**: `k8s/postgresql.yaml` — standalone postgres for minikube testing
