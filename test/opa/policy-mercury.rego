package temporal.authz

import rego.v1

# Configurable: regex to extract team name from AD group strings.
# First capture group becomes the namespace (lowercased).
# Example: "LS-A2-LIEC-Z0-AP-Analytics-TeamMember" -> "analytics"
group_namespace_regex := `LS-A2-LIEC-Z0-AP-([^-]+)-TeamMember`

default allow := false

# Health checks always allowed
allow if {
	input.metadata.is_health_check
}

# System admin role (set by internal-frontend's NoopClaimMapper for internal workers)
allow if {
	input.caller.system_role == "admin"
}

# Admin role -> full system access (all APIs, all namespaces)
allow if {
	is_user_request
	"admin" in input.caller.extensions.roles
}

# Cluster-scoped read APIs -> any authenticated user with a role
# (ListNamespaces, GetClusterInfo, GetSystemInfo, etc.)
allow if {
	is_user_request
	has_any_role
	input.target.scope == "cluster"
	input.target.access == "readonly"
}

# User role + matching group -> write access on namespace (non-admin APIs)
# Prefix match: group "analytics" grants access to "analytics", "analytics-project1", etc.
allow if {
	is_user_request
	"user" in input.caller.extensions.roles
	input.target.scope == "namespace"
	input.target.access != "admin"
	namespace_allowed
}

# User role + matching group -> read access on namespace
# (Subsumed by the write rule above, kept explicit for clarity
#  and in case the write rule is later narrowed to access == "write" only.)
allow if {
	is_user_request
	"user" in input.caller.extensions.roles
	input.target.scope == "namespace"
	input.target.access == "readonly"
	namespace_allowed
}

# User can create namespaces under their team prefix (self-service)
allow if {
	is_user_request
	"user" in input.caller.extensions.roles
	input.target.scope == "namespace"
	input.target.access == "admin"
	input.target.method_name == "RegisterNamespace"
	namespace_allowed
}

# User can update namespaces under their team prefix
allow if {
	is_user_request
	"user" in input.caller.extensions.roles
	input.target.scope == "namespace"
	input.target.access == "admin"
	input.target.method_name == "UpdateNamespace"
	namespace_allowed
}

# Users can list and view Nexus endpoints but not create/update/delete them.
# These are cluster-scoped admin APIs, so we whitelist the read-only ones.
allow if {
	is_user_request
	has_any_role
	input.target.method_name in {"GetNexusEndpoint", "ListNexusEndpoints"}
}

# Application (worker) role + matching space role -> read/write on namespace
allow if {
	is_user_request
	"application" in input.caller.extensions.roles
	input.target.scope == "namespace"
	input.target.access != "admin"
	app_namespace_allowed
}

# Application (worker) role -> cluster-scoped reads
allow if {
	is_user_request
	"application" in input.caller.extensions.roles
	input.target.scope == "cluster"
	input.target.access == "readonly"
}

# --- Helpers ---

# Any authenticated request (has roles claim present)
is_user_request if {
	input.caller.extensions.roles
}

# Caller has at least one recognized role
has_any_role if {
	count(input.caller.extensions.roles) > 0
}

# Prefix match: target namespace must equal the team name or start with "teamname-".
# E.g., group "analytics" allows: "analytics", "analytics-project1", "analytics-foo".
# But "ana" does NOT match "analytics" (requires exact match or dash separator).
namespace_allowed if {
	some ns in namespace_prefixes
	ns == input.target.namespace
}

namespace_allowed if {
	some ns in namespace_prefixes
	startswith(input.target.namespace, sprintf("%s-", [ns]))
}

# Set of lowercase namespace prefixes derived from AD group membership.
# Supports users belonging to multiple groups (multiple namespaces).
namespace_prefixes contains ns if {
	some g in input.caller.extensions.groups
	matches := regex.find_all_string_submatch_n(group_namespace_regex, g, 1)
	count(matches) > 0
	ns := lower(matches[0][1])
}

# Prefix match for application roles: "space.teamA" grants access to "teama", "teama-*".
app_namespace_allowed if {
	some ns in app_namespace_prefixes
	ns == input.target.namespace
}

app_namespace_allowed if {
	some ns in app_namespace_prefixes
	startswith(input.target.namespace, sprintf("%s-", [ns]))
}

# Set of lowercase namespace prefixes derived from "space.<name>" roles.
app_namespace_prefixes contains ns if {
	some r in input.caller.extensions.roles
	startswith(r, "space.")
	ns := lower(substring(r, count("space."), -1))
}

reason := "denied by OPA policy" if not allow
