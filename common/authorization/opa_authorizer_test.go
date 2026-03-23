package authorization

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"go.temporal.io/server/common/config"
	"go.temporal.io/server/common/log"
	"go.uber.org/mock/gomock"
)

type (
	opaAuthorizerSuite struct {
		suite.Suite
		*require.Assertions

		controller *gomock.Controller
		authorizer Authorizer
	}
)

func TestOPAAuthorizerSuite(t *testing.T) {
	s := new(opaAuthorizerSuite)
	suite.Run(t, s)
}

func (s *opaAuthorizerSuite) SetupTest() {
	s.Assertions = require.New(s.T())
	s.controller = gomock.NewController(s.T())

	var err error
	s.authorizer, err = NewOPAAuthorizer(&config.OPAConfig{}, log.NewNoopLogger())
	s.NoError(err)
}

func (s *opaAuthorizerSuite) TearDownTest() {
	s.controller.Finish()
}

// TestAuthorize_DefaultPolicyParity validates the default OPA policy produces
// identical decisions to the defaultAuthorizer for all standard test cases.
func (s *opaAuthorizerSuite) TestAuthorize_DefaultPolicyParity() {
	testCases := []struct {
		Name     string
		Claims   Claims
		Target   CallTarget
		Decision Decision
	}{
		// SystemAdmin is allowed on everything
		{"SystemAdminOnFooBar", claimsSystemAdmin, targetNamespaceWriteBar, DecisionAllow},
		{"SystemAdminOnAdminAPI", claimsSystemAdmin, targetAdminAPI, DecisionAllow},
		{"SystemAdminOnStartWorkflow", claimsSystemAdmin, targetStartWorkflow, DecisionAllow},

		// SystemWriter is allowed on all non-admin APIs
		{"SystemWriterOnFooBar", claimsSystemWriter, targetNamespaceWriteBar, DecisionAllow},
		{"SystemWriterOnAdminAPI", claimsSystemWriter, targetAdminAPI, DecisionDeny},
		{"SystemWriterOnStartWorkflow", claimsSystemWriter, targetStartWorkflow, DecisionAllow},

		// SystemReader is allowed on read-only APIs only
		{"SystemReaderOnFooBar", claimsSystemReader, targetNamespaceWriteBar, DecisionDeny},
		{"SystemReaderOnAdminAPI", claimsSystemReader, targetAdminAPI, DecisionDeny},
		{"SystemReaderOnStartWorkflow", claimsSystemReader, targetStartWorkflow, DecisionDeny},

		// NamespaceAdmin on their namespace
		{"NamespaceAdminOnAdminAPI", claimsNamespaceAdmin, targetAdminAPI, DecisionDeny},
		{"NamespaceAdminOnStartWorkflow", claimsNamespaceAdmin, targetStartWorkflow, DecisionAllow},
		{"NamespaceAdminOnFooBar", claimsNamespaceAdmin, targetNamespaceWriteBar, DecisionDeny},

		{"BarAdminOnFooBar", claimsBarAdmin, targetNamespaceWriteBar, DecisionAllow},
		{"BarAdminOnFooBAR", claimsBarAdmin, targetNamespaceWriteBAR, DecisionDeny},

		// NamespaceWriter
		{"NamespaceWriterOnAdminAPI", claimsNamespaceWriter, targetAdminAPI, DecisionDeny},
		{"NamespaceWriterOnStartWorkflow", claimsNamespaceWriter, targetStartWorkflow, DecisionAllow},
		{"NamespaceWriterOnOperatorNamespaceRead", claimsNamespaceWriter, targetOperatorNamespaceRead, DecisionAllow},
		{"NamespaceWriterOnFooBar", claimsNamespaceWriter, targetNamespaceWriteBar, DecisionDeny},

		// NamespaceReader
		{"NamespaceReaderOnAdminAPI", claimsNamespaceReader, targetAdminAPI, DecisionDeny},
		{"NamespaceReaderOnStartWorkflow", claimsNamespaceReader, targetStartWorkflow, DecisionDeny},
		{"NamespaceReaderOnFooBar", claimsNamespaceReader, targetNamespaceWriteBar, DecisionDeny},
		{"NamespaceReaderOnListWorkflow", claimsNamespaceReader, targetGetSystemInfo, DecisionAllow},
		{"NamespaceReaderOnOperatorNamespaceRead", claimsNamespaceReader, targetOperatorNamespaceRead, DecisionAllow},

		// Health check allowed to everyone
		{"RoleNoneOnGetSystemInfo", claimsNone, targetGetSystemInfo, DecisionAllow},
		{"NamespaceReaderOnGetSystemInfo", claimsNamespaceReader, targetGetSystemInfo, DecisionAllow},
		{"RoleNoneOnHealthCheck", claimsNone, targetGrpcHealthCheck, DecisionAllow},
		{"NamespaceReaderOnHealthCheck", claimsNamespaceReader, targetGrpcHealthCheck, DecisionAllow},
	}

	for _, tt := range testCases {
		result, err := s.authorizer.Authorize(context.TODO(), &tt.Claims, &tt.Target)
		s.NoError(err)
		s.Equal(tt.Decision, result.Decision, "Failed case: %v", tt.Name)
	}
}

func (s *opaAuthorizerSuite) TestAuthorize_NilClaims() {
	result, err := s.authorizer.Authorize(context.TODO(), nil, &targetStartWorkflow)
	s.NoError(err)
	s.Equal(DecisionDeny, result.Decision)
}

func (s *opaAuthorizerSuite) TestAuthorize_CustomPolicy() {
	// Custom policy that denies TerminateWorkflowExecution for everyone except system admins
	customPolicy := `package temporal.authz

import rego.v1

default allow := false

allow if {
	input.metadata.is_health_check
}

allow if {
	input.caller.system_role == "admin"
}

allow if {
	input.caller.system_role == "writer"
	input.target.access != "admin"
	input.target.method_name != "TerminateWorkflowExecution"
}
`
	authorizer, err := NewOPAAuthorizer(&config.OPAConfig{
		PolicyInline: customPolicy,
	}, log.NewNoopLogger())
	s.NoError(err)

	// System admin can still terminate
	result, err := authorizer.Authorize(context.TODO(), &claimsSystemAdmin, &CallTarget{
		APIName:   "/temporal.api.workflowservice.v1.WorkflowService/TerminateWorkflowExecution",
		Namespace: testNamespace,
	})
	s.NoError(err)
	s.Equal(DecisionAllow, result.Decision)

	// System writer cannot terminate
	result, err = authorizer.Authorize(context.TODO(), &claimsSystemWriter, &CallTarget{
		APIName:   "/temporal.api.workflowservice.v1.WorkflowService/TerminateWorkflowExecution",
		Namespace: testNamespace,
	})
	s.NoError(err)
	s.Equal(DecisionDeny, result.Decision)

	// System writer can still do other write ops
	result, err = authorizer.Authorize(context.TODO(), &claimsSystemWriter, &targetStartWorkflow)
	s.NoError(err)
	s.Equal(DecisionAllow, result.Decision)
}

func (s *opaAuthorizerSuite) TestAuthorize_PolicyFromDirectory() {
	dir := s.T().TempDir()

	err := os.WriteFile(filepath.Join(dir, "policy.rego"), []byte(defaultOPAPolicy), 0644)
	s.NoError(err)

	authorizer, err := NewOPAAuthorizer(&config.OPAConfig{
		PolicyDir: dir,
	}, log.NewNoopLogger())
	s.NoError(err)

	result, err := authorizer.Authorize(context.TODO(), &claimsSystemAdmin, &targetStartWorkflow)
	s.NoError(err)
	s.Equal(DecisionAllow, result.Decision)

	result, err = authorizer.Authorize(context.TODO(), &claimsSystemReader, &targetStartWorkflow)
	s.NoError(err)
	s.Equal(DecisionDeny, result.Decision)
}

func (s *opaAuthorizerSuite) TestAuthorize_EmptyPolicyDir() {
	dir := s.T().TempDir()
	_, err := NewOPAAuthorizer(&config.OPAConfig{
		PolicyDir: dir,
	}, log.NewNoopLogger())
	s.Error(err)
	s.Contains(err.Error(), "no .rego files found")
}

func (s *opaAuthorizerSuite) TestAuthorize_InvalidPolicy() {
	_, err := NewOPAAuthorizer(&config.OPAConfig{
		PolicyInline: "this is not valid rego!!!",
	}, log.NewNoopLogger())
	s.Error(err)
	s.Contains(err.Error(), "failed to compile OPA policy")
}

func (s *opaAuthorizerSuite) TestGetAuthorizerFromConfigOPA() {
	cfg := config.Authorization{Authorizer: "opa"}
	auth, err := GetAuthorizerFromConfig(&cfg, log.NewNoopLogger())
	s.NoError(err)
	s.NotNil(auth)
	s.True(reflect.TypeOf(auth) == reflect.TypeOf(&opaAuthorizer{}))
}

func (s *opaAuthorizerSuite) TestRoleToString() {
	s.Equal("admin", roleToString(RoleAdmin))
	s.Equal("writer", roleToString(RoleWriter))
	s.Equal("reader", roleToString(RoleReader))
	s.Equal("worker", roleToString(RoleWorker))
	s.Equal("", roleToString(RoleUndefined))
	// Combined roles resolve to highest
	s.Equal("admin", roleToString(RoleAdmin|RoleWriter))
	s.Equal("writer", roleToString(RoleWriter|RoleReader))
}
