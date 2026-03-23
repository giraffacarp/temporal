package authorization

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/open-policy-agent/opa/v1/rego"
	"go.temporal.io/server/common/api"
	"go.temporal.io/server/common/config"
	"go.temporal.io/server/common/log"
	"go.temporal.io/server/common/log/tag"
)

const defaultOPAQuery = "data.temporal.authz.allow"

const defaultOPAPolicy = `package temporal.authz

import rego.v1

default allow := false

# Health checks are always allowed
allow if {
	input.metadata.is_health_check
}

# System admin can access everything
allow if {
	input.caller.system_role == "admin"
}

# System writer can access non-admin APIs
allow if {
	input.caller.system_role == "writer"
	input.target.access != "admin"
}

# System reader can access read-only APIs
allow if {
	input.caller.system_role == "reader"
	input.target.access == "readonly"
}

# Namespace admin can access all APIs on their namespace
allow if {
	input.target.scope == "namespace"
	input.caller.namespace_roles[input.target.namespace] == "admin"
}

# Namespace writer can access non-admin APIs on their namespace
allow if {
	input.target.scope == "namespace"
	input.caller.namespace_roles[input.target.namespace] == "writer"
	input.target.access != "admin"
}

# Namespace reader can access read-only APIs on their namespace
allow if {
	input.target.scope == "namespace"
	input.caller.namespace_roles[input.target.namespace] == "reader"
	input.target.access == "readonly"
}

reason := "denied by OPA policy" if not allow
`

type opaAuthorizer struct {
	preparedQuery rego.PreparedEvalQuery
	logger        log.Logger
}

var _ Authorizer = (*opaAuthorizer)(nil)

// NewOPAAuthorizer creates an OPA-based authorizer that evaluates Rego policies in-process.
func NewOPAAuthorizer(cfg *config.OPAConfig, logger log.Logger) (Authorizer, error) {
	query := cfg.Query
	if query == "" {
		query = defaultOPAQuery
	}

	modules, err := loadOPAModules(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to load OPA policies: %w", err)
	}

	regoArgs := []func(*rego.Rego){
		rego.Query(query),
	}
	for name, content := range modules {
		regoArgs = append(regoArgs, rego.Module(name, content))
	}

	r := rego.New(regoArgs...)
	pq, err := r.PrepareForEval(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to compile OPA policy: %w", err)
	}

	logger.Info("OPA authorizer initialized", tag.NewInt("policy-modules", len(modules)))

	return &opaAuthorizer{
		preparedQuery: pq,
		logger:        logger,
	}, nil
}

func (a *opaAuthorizer) Authorize(ctx context.Context, claims *Claims, target *CallTarget) (Result, error) {
	if IsHealthCheckAPI(target.APIName) {
		return resultAllow, nil
	}
	if claims == nil {
		return resultDeny, nil
	}

	input := buildOPAInput(claims, target)

	rs, err := a.preparedQuery.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		a.logger.Error("OPA evaluation error", tag.Error(err))
		return resultDeny, fmt.Errorf("OPA evaluation failed: %w", err)
	}

	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return resultDeny, nil
	}

	allowed, ok := rs[0].Expressions[0].Value.(bool)
	if !ok || !allowed {
		return resultDeny, nil
	}

	return resultAllow, nil
}

// loadOPAModules loads Rego policy modules from the configured source.
func loadOPAModules(cfg *config.OPAConfig) (map[string]string, error) {
	if cfg.PolicyDir != "" {
		return loadOPAModulesFromDir(cfg.PolicyDir)
	}
	if cfg.PolicyInline != "" {
		return map[string]string{"inline.rego": cfg.PolicyInline}, nil
	}
	return map[string]string{"default.rego": defaultOPAPolicy}, nil
}

func loadOPAModulesFromDir(dir string) (map[string]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.rego"))
	if err != nil {
		return nil, fmt.Errorf("failed to glob policy dir %q: %w", dir, err)
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no .rego files found in policy dir %q", dir)
	}

	modules := make(map[string]string, len(matches))
	for _, path := range matches {
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("failed to read policy file %q: %w", path, err)
		}
		modules[filepath.Base(path)] = string(content)
	}
	return modules, nil
}

// opaInput is the structured input sent to OPA for authorization decisions.
type opaInput struct {
	Caller   opaCaller   `json:"caller"`
	Target   opaTarget   `json:"target"`
	Metadata opaMetadata `json:"metadata"`
}

type opaCaller struct {
	Subject        string            `json:"subject"`
	SystemRole     string            `json:"system_role"`
	NamespaceRoles map[string]string `json:"namespace_roles"`
	Extensions     any               `json:"extensions,omitempty"`
}

type opaTarget struct {
	APIName    string `json:"api_name"`
	MethodName string `json:"method_name"`
	Namespace  string `json:"namespace,omitempty"`
	Scope      string `json:"scope"`
	Access     string `json:"access"`
}

type opaMetadata struct {
	IsHealthCheck bool `json:"is_health_check"`
}

func buildOPAInput(claims *Claims, target *CallTarget) opaInput {
	metadata := api.GetMethodMetadata(target.APIName)

	nsRoles := make(map[string]string, len(claims.Namespaces))
	for ns, role := range claims.Namespaces {
		nsRoles[ns] = roleToString(role)
	}

	return opaInput{
		Caller: opaCaller{
			Subject:        claims.Subject,
			SystemRole:     roleToString(claims.System),
			NamespaceRoles: nsRoles,
			Extensions:     claims.Extensions,
		},
		Target: opaTarget{
			APIName:    target.APIName,
			MethodName: api.MethodName(target.APIName),
			Namespace:  target.Namespace,
			Scope:      scopeToString(metadata.Scope),
			Access:     accessToString(metadata.Access),
		},
		Metadata: opaMetadata{
			IsHealthCheck: IsHealthCheckAPI(target.APIName),
		},
	}
}

func roleToString(r Role) string {
	if r >= RoleAdmin {
		return "admin"
	}
	if r >= RoleWriter {
		return "writer"
	}
	if r >= RoleReader {
		return "reader"
	}
	if r >= RoleWorker {
		return "worker"
	}
	return ""
}

func scopeToString(s api.Scope) string {
	switch s {
	case api.ScopeCluster:
		return "cluster"
	case api.ScopeNamespace:
		return "namespace"
	default:
		return "unknown"
	}
}

func accessToString(a api.Access) string {
	switch a {
	case api.AccessReadOnly:
		return "readonly"
	case api.AccessWrite:
		return "write"
	case api.AccessAdmin:
		return "admin"
	default:
		return "unknown"
	}
}
