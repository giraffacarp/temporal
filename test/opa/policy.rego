package temporal.authz

import rego.v1

default allow := false

# System admin — full access to everything
allow if {
	some p in input.claims.permissions
	p == "temporal-system:admin"
}

# Namespace-scoped permissions: <namespace>:<role>
# Roles: admin, write, read, worker

# admin gets full access to their namespace
allow if {
	some p in input.claims.permissions
	parts := split(p, ":")
	count(parts) == 2
	parts[0] == input.target.namespace
	parts[1] == "admin"
}

# write access — allows mutations
allow if {
	some p in input.claims.permissions
	parts := split(p, ":")
	count(parts) == 2
	parts[0] == input.target.namespace
	role := parts[1]
	role == "write"
	not is_admin_api
}

# read access — allows read-only operations
allow if {
	some p in input.claims.permissions
	parts := split(p, ":")
	count(parts) == 2
	parts[0] == input.target.namespace
	role := parts[1]
	role == "read"
	is_read_only
}

# worker access — allows worker operations
allow if {
	some p in input.claims.permissions
	parts := split(p, ":")
	count(parts) == 2
	parts[0] == input.target.namespace
	role := parts[1]
	role == "worker"
	is_worker_api
}

# Read-only APIs
is_read_only if {
	input.target.api_name in {
		"DescribeNamespace",
		"GetWorkflowExecutionHistory",
		"GetWorkflowExecutionHistoryReverse",
		"ListOpenWorkflowExecutions",
		"ListClosedWorkflowExecutions",
		"ListWorkflowExecutions",
		"ListArchivedWorkflowExecutions",
		"ScanWorkflowExecutions",
		"CountWorkflowExecutions",
		"GetSearchAttributes",
		"DescribeWorkflowExecution",
		"DescribeTaskQueue",
		"GetClusterInfo",
		"GetSystemInfo",
		"ListTaskQueuePartitions",
		"QueryWorkflow",
	}
}

# Admin-only APIs
is_admin_api if {
	input.target.api_name in {
		"RegisterNamespace",
		"UpdateNamespace",
		"DeprecateNamespace",
	}
}

# Worker APIs
is_worker_api if {
	input.target.api_name in {
		"PollWorkflowTaskQueue",
		"PollActivityTaskQueue",
		"RespondWorkflowTaskCompleted",
		"RespondWorkflowTaskFailed",
		"RespondActivityTaskCompleted",
		"RespondActivityTaskCompletedById",
		"RespondActivityTaskFailed",
		"RespondActivityTaskFailedById",
		"RespondActivityTaskCanceled",
		"RespondActivityTaskCanceledById",
		"RecordActivityTaskHeartbeat",
		"RecordActivityTaskHeartbeatById",
	}
}
