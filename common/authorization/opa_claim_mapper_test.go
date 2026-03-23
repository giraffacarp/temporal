package authorization

import (
	"crypto/x509/pkix"
	"testing"

	"github.com/stretchr/testify/suite"
	"go.temporal.io/server/common/config"
	"go.temporal.io/server/common/log"
)

type opaClaimMapperSuite struct {
	suite.Suite
	logger log.Logger
}

func TestOPAClaimMapperSuite(t *testing.T) {
	suite.Run(t, new(opaClaimMapperSuite))
}

func (s *opaClaimMapperSuite) SetupTest() {
	s.logger = log.NewNoopLogger()
}

func (s *opaClaimMapperSuite) TestMTLSOnly() {
	cfg := &config.Authorization{}
	mapper := NewOPAClaimMapper(nil, cfg, s.logger)

	authInfo := &AuthInfo{
		TLSSubject: &pkix.Name{
			CommonName:         "cicd-pipeline",
			Organization:       []string{"Platform"},
			OrganizationalUnit: []string{"CI"},
			Country:            []string{"AT"},
		},
	}

	claims, err := mapper.GetClaims(authInfo)
	s.NoError(err)
	s.Equal("cicd-pipeline", claims.Subject)

	ext := claims.Extensions.(map[string]interface{})
	s.Equal("mtls", ext["auth_type"])
	s.Equal("cicd-pipeline", ext["cn"])
	s.Equal([]string{"Platform"}, ext["org"])
	s.Equal([]string{"CI"}, ext["ou"])
	s.Equal([]string{"AT"}, ext["country"])

	// mTLS has no permissions claim, so no Temporal roles are set
	s.Equal(RoleUndefined, claims.System)
	s.Nil(claims.Namespaces)
}

func (s *opaClaimMapperSuite) TestMTLS_ConfiguredFields() {
	cfg := &config.Authorization{
		OPA: config.OPAConfig{
			TLSCertFields: []string{"cn", "org"},
		},
	}
	mapper := NewOPAClaimMapper(nil, cfg, s.logger)

	authInfo := &AuthInfo{
		TLSSubject: &pkix.Name{
			CommonName:         "service-a",
			Organization:       []string{"Eng"},
			OrganizationalUnit: []string{"Backend"},
			Country:            []string{"US"},
		},
	}

	claims, err := mapper.GetClaims(authInfo)
	s.NoError(err)

	ext := claims.Extensions.(map[string]interface{})
	s.Equal("service-a", ext["cn"])
	s.Equal([]string{"Eng"}, ext["org"])
	// These should NOT be extracted
	s.Nil(ext["ou"])
	s.Nil(ext["country"])
}

func (s *opaClaimMapperSuite) TestNoAuth() {
	cfg := &config.Authorization{}
	mapper := NewOPAClaimMapper(nil, cfg, s.logger)

	claims, err := mapper.GetClaims(&AuthInfo{})
	s.NoError(err)
	s.Equal("", claims.Subject)
	s.Nil(claims.Extensions)
	s.Equal(RoleUndefined, claims.System)
}
