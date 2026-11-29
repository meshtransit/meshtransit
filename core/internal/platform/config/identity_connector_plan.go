package config

import (
	"meshtransit.net/core/internal/domain/identity/signin"
)

// IdentityConnectorPlan is the broker's sign-in connectors as setup ensures
// them in Core's database (schema 337): the generic-OIDC connector the login
// profile signs in through (the template) and the typed ones. It is read
// from the very settings the broker runs from (the OIDC connector variables
// and MESHTRANSIT_IDENTITY_CONNECTORS_FILE), so the upstream Core records is
// the upstream the broker serves.
type IdentityConnectorPlan struct {
	Template   signin.Connector
	Connectors []signin.Connector
}

// LoadIdentityConnectorPlan reads the broker's connector settings.
func LoadIdentityConnectorPlan(lookup LookupFunc) (IdentityConnectorPlan, error) {
	id, err := requiredValue(lookup, envIdentityOIDCConnectorID, validateIdentityObjectID)
	if err != nil {
		return IdentityConnectorPlan{}, err
	}
	displayName, err := requiredValue(lookup, envIdentityOIDCConnectorDisplayName, validateIdentityDisplayName)
	if err != nil {
		return IdentityConnectorPlan{}, err
	}
	issuer, err := requiredValue(lookup, envIdentityOIDCConnectorIssuer, validateConnectorIssuer)
	if err != nil {
		return IdentityConnectorPlan{}, err
	}
	template, err := signin.NewOIDC(id, displayName, issuer)
	if err != nil {
		return IdentityConnectorPlan{}, settingError(envIdentityOIDCConnectorID)
	}
	typed, err := loadIdentityTypedConnectors(lookup, id)
	if err != nil {
		return IdentityConnectorPlan{}, err
	}
	plan := IdentityConnectorPlan{Template: template, Connectors: make([]signin.Connector, 0, len(typed))}
	for _, connector := range typed {
		value, err := signin.NewTyped(connector.ID, signin.Kind(connector.Kind), connector.DisplayName)
		if err != nil {
			return IdentityConnectorPlan{}, settingError(envIdentityConnectorsFile)
		}
		plan.Connectors = append(plan.Connectors, value)
	}
	return plan, nil
}
