package authorization

import (
	"fmt"
	"strings"

	"go.temporal.io/server/common/config"
	"go.temporal.io/server/common/log"
	"go.temporal.io/server/common/primitives"
)

var defaultJWTClaimNames = []string{"groups", "email", "permissions"}

var allTLSCertFields = []string{
	"cn", "serial_number", "org", "ou",
	"country", "province", "locality",
	"street_address", "postal_code", "dn",
}

// opaClaimMapper extracts identity information from JWT tokens and/or mTLS certificates.
// It populates both Temporal's standard roles (System, Namespaces) from the permissions claim
// AND passes raw JWT claims and cert fields through to OPA via Claims.Extensions.
// This hybrid approach allows OPA policies to use Temporal's built-in roles, custom extensions, or both.
type opaClaimMapper struct {
	keyProvider          TokenKeyProvider
	logger               log.Logger
	jwtClaimNames        []string
	tlsCertFields        map[string]bool
	permissionsClaimName string
}

var _ ClaimMapper = (*opaClaimMapper)(nil)

func NewOPAClaimMapper(provider TokenKeyProvider, cfg *config.Authorization, logger log.Logger) ClaimMapper {
	jwtClaimNames := cfg.OPA.JWTClaimNames
	if len(jwtClaimNames) == 0 {
		jwtClaimNames = defaultJWTClaimNames
	}

	tlsFields := cfg.OPA.TLSCertFields
	if len(tlsFields) == 0 {
		tlsFields = allTLSCertFields
	}
	tlsCertFields := make(map[string]bool, len(tlsFields))
	for _, f := range tlsFields {
		tlsCertFields[strings.ToLower(f)] = true
	}

	permissionsClaimName := cfg.PermissionsClaimName
	if permissionsClaimName == "" {
		permissionsClaimName = "permissions"
	}

	return &opaClaimMapper{
		keyProvider:          provider,
		logger:               logger,
		jwtClaimNames:        jwtClaimNames,
		tlsCertFields:        tlsCertFields,
		permissionsClaimName: permissionsClaimName,
	}
}

func (m *opaClaimMapper) GetClaims(authInfo *AuthInfo) (*Claims, error) {
	claims := Claims{}
	extensions := make(map[string]interface{})

	// Extract mTLS certificate fields
	if authInfo.TLSSubject != nil {
		claims.Subject = authInfo.TLSSubject.CommonName
		extensions["auth_type"] = "mtls"

		tlsFieldValues := map[string]interface{}{
			"cn":             authInfo.TLSSubject.CommonName,
			"serial_number":  authInfo.TLSSubject.SerialNumber,
			"org":            authInfo.TLSSubject.Organization,
			"ou":             authInfo.TLSSubject.OrganizationalUnit,
			"country":        authInfo.TLSSubject.Country,
			"province":       authInfo.TLSSubject.Province,
			"locality":       authInfo.TLSSubject.Locality,
			"street_address": authInfo.TLSSubject.StreetAddress,
			"postal_code":    authInfo.TLSSubject.PostalCode,
			"dn":             authInfo.TLSSubject.String(),
		}
		for field := range m.tlsCertFields {
			if val, ok := tlsFieldValues[field]; ok {
				extensions[field] = val
			}
		}
	}

	// Extract JWT claims
	if authInfo.AuthToken != "" {
		parts := strings.SplitN(authInfo.AuthToken, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
			return nil, fmt.Errorf("unexpected authorization token format")
		}

		jwtClaims, err := parseJWTWithAudience(parts[1], m.keyProvider, authInfo.Audience)
		if err != nil {
			return nil, err
		}

		// Set subject from JWT if not already set by mTLS
		if claims.Subject == "" {
			if sub, ok := jwtClaims["sub"].(string); ok {
				claims.Subject = sub
			}
		}

		extensions["auth_type"] = "jwt"
		if authInfo.TLSSubject != nil {
			extensions["auth_type"] = "mtls+jwt"
		}

		// Extract configured claim names into extensions
		for _, name := range m.jwtClaimNames {
			if val, ok := jwtClaims[name]; ok {
				extensions[name] = val
			}
		}

		// Parse permissions claim into Temporal roles (hybrid: roles + extensions)
		if permissions, ok := jwtClaims[m.permissionsClaimName].([]interface{}); ok {
			for _, perm := range permissions {
				p, ok := perm.(string)
				if !ok {
					continue
				}
				parts := strings.SplitN(p, ":", 2)
				if len(parts) != 2 {
					continue
				}
				ns, role := parts[0], permissionToRole(parts[1])
				if role == RoleUndefined {
					continue
				}
				if ns == primitives.SystemLocalNamespace {
					claims.System |= role
				} else {
					if claims.Namespaces == nil {
						claims.Namespaces = make(map[string]Role)
					}
					claims.Namespaces[ns] |= role
				}
			}
		}
	}

	if len(extensions) > 0 {
		claims.Extensions = extensions
	}

	return &claims, nil
}
