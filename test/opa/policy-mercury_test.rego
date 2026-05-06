package temporal.authz

import rego.v1

# --- Test: Health check always allowed ---

test_health_check_allowed if {
	allow with input as {
		"caller": {"extensions": {}},
		"target": {"scope": "namespace", "access": "readonly", "namespace": "analytics"},
		"metadata": {"is_health_check": true},
	}
}

# --- Test: Admin role grants full access ---

test_admin_can_access_any_namespace if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["admin"], "groups": ["LS-A2-LIEC-Z0-AP-Platform-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "anything"},
		"metadata": {"is_health_check": false},
	}
}

test_admin_can_access_cluster_admin if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["admin"], "groups": []}},
		"target": {"scope": "cluster", "access": "admin", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Cluster-scoped read APIs for any authenticated user ---

test_user_can_list_namespaces if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["SomeOtherGroup"]}},
		"target": {"scope": "cluster", "access": "readonly", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}

test_user_cannot_cluster_write if {
	not allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["SomeOtherGroup"]}},
		"target": {"scope": "cluster", "access": "write", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: User role + matching group -> namespace write access ---

test_user_can_write_own_namespace if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "analytics"},
		"metadata": {"is_health_check": false},
	}
}

test_user_can_read_own_namespace if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "readonly", "namespace": "analytics"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Self-service namespace creation ---

test_user_can_create_own_namespace if {
	allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "analytics-project1", "method_name": "RegisterNamespace"},
		"metadata": {"is_health_check": false},
	}
}

test_user_can_create_exact_namespace if {
	allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "analytics", "method_name": "RegisterNamespace"},
		"metadata": {"is_health_check": false},
	}
}

test_user_cannot_create_other_namespace if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "platform", "method_name": "RegisterNamespace"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Self-service namespace update ---

test_user_can_update_own_namespace if {
	allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "analytics", "method_name": "UpdateNamespace"},
		"metadata": {"is_health_check": false},
	}
}

test_user_can_update_sub_namespace if {
	allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "analytics-project1", "method_name": "UpdateNamespace"},
		"metadata": {"is_health_check": false},
	}
}

test_user_cannot_update_other_namespace if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "platform", "method_name": "UpdateNamespace"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: User CANNOT delete or deprecate namespaces ---

test_user_cannot_delete_own_namespace if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "analytics", "method_name": "DeleteNamespace"},
		"metadata": {"is_health_check": false},
	}
}

test_user_cannot_deprecate_own_namespace if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "analytics", "method_name": "DeprecateNamespace"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Generic admin API still blocked for users ---

test_user_cannot_generic_admin_own_namespace if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "analytics", "method_name": "SomeOtherAdminAPI"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: User CANNOT access other namespace ---

test_user_cannot_write_other_namespace if {
	not allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "platform"},
		"metadata": {"is_health_check": false},
	}
}

test_user_cannot_read_other_namespace if {
	not allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "readonly", "namespace": "platform"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Group regex extracts and lowercases team name ---

test_group_regex_lowercases if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "analytics"},
		"metadata": {"is_health_check": false},
	}
}

test_group_regex_no_match if {
	not allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["SomeOtherGroup"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "analytics"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Prefix matching -> team can access sub-namespaces ---

test_prefix_match_exact if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "analytics"},
		"metadata": {"is_health_check": false},
	}
}

test_prefix_match_subproject if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "analytics-project1"},
		"metadata": {"is_health_check": false},
	}
}

test_prefix_match_deep_subproject if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "readonly", "namespace": "analytics-project2-staging"},
		"metadata": {"is_health_check": false},
	}
}

test_prefix_no_partial_team_match if {
	not allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Ana-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "analytics"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Multiple groups -> access to multiple namespaces ---

test_multi_group_user if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember", "LS-A2-LIEC-Z0-AP-Platform-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "platform"},
		"metadata": {"is_health_check": false},
	}
}

test_multi_group_subproject if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember", "LS-A2-LIEC-Z0-AP-Platform-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "platform-prod"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Nexus endpoint access ---

test_user_can_list_nexus_endpoints if {
	allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "cluster", "access": "admin", "namespace": "", "method_name": "ListNexusEndpoints"},
		"metadata": {"is_health_check": false},
	}
}

test_user_can_get_nexus_endpoint if {
	allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": []}},
		"target": {"scope": "cluster", "access": "admin", "namespace": "", "method_name": "GetNexusEndpoint"},
		"metadata": {"is_health_check": false},
	}
}

test_user_cannot_create_nexus_endpoint if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": []}},
		"target": {"scope": "cluster", "access": "admin", "namespace": "", "method_name": "CreateNexusEndpoint"},
		"metadata": {"is_health_check": false},
	}
}

test_user_cannot_delete_nexus_endpoint if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["user"], "groups": []}},
		"target": {"scope": "cluster", "access": "admin", "namespace": "", "method_name": "DeleteNexusEndpoint"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: No roles -> denied ---

test_no_roles_denied_namespace if {
	not allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": [], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "analytics"},
		"metadata": {"is_health_check": false},
	}
}

test_no_roles_denied_cluster_read if {
	not allow with input as {
		"caller": {"extensions": {"scp": "access_as_user", "roles": [], "groups": []}},
		"target": {"scope": "cluster", "access": "readonly", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Worker (access_as_application) with roles is allowed ---

test_worker_cluster_read if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_application", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "cluster", "access": "readonly", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}

test_worker_namespace_write if {
	allow with input as {
		"caller": {"extensions": {"scp": "access_as_application", "roles": ["user"], "groups": ["LS-A2-LIEC-Z0-AP-Analytics-TeamMember"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "analytics"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: Application (worker) with space.X roles ---

test_app_can_write_own_namespace if {
	allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "teama"},
		"metadata": {"is_health_check": false},
	}
}

test_app_can_read_own_namespace if {
	allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA"]}},
		"target": {"scope": "namespace", "access": "readonly", "namespace": "teama"},
		"metadata": {"is_health_check": false},
	}
}

test_app_can_access_sub_namespace if {
	allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "teama-project1"},
		"metadata": {"is_health_check": false},
	}
}

test_app_cannot_access_other_namespace if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "teamb"},
		"metadata": {"is_health_check": false},
	}
}

test_app_cannot_admin_own_namespace if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA"]}},
		"target": {"scope": "namespace", "access": "admin", "namespace": "teama"},
		"metadata": {"is_health_check": false},
	}
}

test_app_can_cluster_read if {
	allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA"]}},
		"target": {"scope": "cluster", "access": "readonly", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}

test_app_cannot_cluster_write if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA"]}},
		"target": {"scope": "cluster", "access": "write", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}

test_app_multi_space_roles if {
	allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA", "space.teamB"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "teamb"},
		"metadata": {"is_health_check": false},
	}
}

test_app_no_partial_match if {
	not allow with input as {
		"caller": {"extensions": {"roles": ["application", "space.teamA"]}},
		"target": {"scope": "namespace", "access": "write", "namespace": "teamax"},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: ID token without scp but with roles is allowed ---

test_no_scp_with_roles_allowed if {
	allow with input as {
		"caller": {"extensions": {"roles": ["admin"], "groups": []}},
		"target": {"scope": "cluster", "access": "readonly", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}

# --- Test: No roles at all is denied ---

test_no_extensions_denied if {
	not allow with input as {
		"caller": {"extensions": {}},
		"target": {"scope": "cluster", "access": "readonly", "namespace": ""},
		"metadata": {"is_health_check": false},
	}
}
