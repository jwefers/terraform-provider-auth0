package guardian

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/auth0/go-auth0/management"
	"github.com/hashicorp/go-cty/cty"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/stretchr/testify/assert"
)

// factorBlockValue builds the single-element list of the factor block stored
// under key, with every attribute the configuration does not state left null.
func factorBlockValue(t *testing.T, key string, attrs map[string]cty.Value) cty.Value {
	t.Helper()

	sm := schema.InternalMap(NewResource().Schema)
	element := sm.CoreConfigSchema().ImpliedType().AttributeTypes()[key].ElementType()

	values := make(map[string]cty.Value, len(attrs))
	for name, ty := range element.AttributeTypes() {
		values[name] = cty.NullVal(ty)
	}
	for name, val := range attrs {
		values[name] = val
	}

	return cty.ListVal([]cty.Value{cty.ObjectVal(values)})
}

// recordingAPI serves every endpoint the guardian expanders hit and records the
// requests they make as "METHOD /path body".
func recordingAPI(t *testing.T) (*management.Management, *[]string) {
	t.Helper()

	var calls []string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		calls = append(calls, fmt.Sprintf("%s %s %s", r.Method, r.URL.Path, strings.TrimSpace(string(body))))

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			// Phone consolidated experience off, so that the phone provider
			// endpoints are reachable.
			_, _ = w.Write([]byte(`{"phone_consolidated_experience": false}`))
		}
	}))
	t.Cleanup(server.Close)

	api, err := management.New(server.URL, management.WithInsecure(), management.WithStaticToken("insecure"))
	assert.NoError(t, err)

	return api, &calls
}

func TestUpdateFactorsWriteEnablementOnlyWhenStated(t *testing.T) {
	t.Parallel()

	const (
		enableSMS           = `PUT /api/v2/guardian/factors/sms {"enabled":true}`
		disableSMS          = `PUT /api/v2/guardian/factors/sms {"enabled":false}`
		disablePush         = `PUT /api/v2/guardian/factors/push-notification {"enabled":false}`
		disableWebAuthnRoam = `PUT /api/v2/guardian/factors/webauthn-roaming {"enabled":false}`
	)

	testCases := []struct {
		name     string
		key      string
		update   func(context.Context, *schema.ResourceData, *management.Management) error
		blocks   map[string]cty.Value
		expected []string
	}{
		{
			name:   "webauthn roaming settings without enabled",
			key:    "webauthn_roaming",
			update: updateWebAuthnRoaming,
			blocks: map[string]cty.Value{
				"webauthn_roaming": factorBlockValue(t, "webauthn_roaming", map[string]cty.Value{
					"user_verification": cty.StringVal("preferred"),
				}),
			},
			expected: []string{
				`PUT /api/v2/guardian/factors/webauthn-roaming/settings {"userVerification":"preferred"}`,
			},
		},
		{
			name:   "webauthn roaming explicitly enabled",
			key:    "webauthn_roaming",
			update: updateWebAuthnRoaming,
			blocks: map[string]cty.Value{
				"webauthn_roaming": factorBlockValue(t, "webauthn_roaming", map[string]cty.Value{
					"enabled":           cty.True,
					"user_verification": cty.StringVal("preferred"),
				}),
			},
			expected: []string{
				`PUT /api/v2/guardian/factors/webauthn-roaming {"enabled":true}`,
				`PUT /api/v2/guardian/factors/webauthn-roaming/settings {"userVerification":"preferred"}`,
			},
		},
		{
			name:   "webauthn roaming explicitly disabled skips its settings",
			key:    "webauthn_roaming",
			update: updateWebAuthnRoaming,
			blocks: map[string]cty.Value{
				"webauthn_roaming": factorBlockValue(t, "webauthn_roaming", map[string]cty.Value{
					"enabled":           cty.False,
					"user_verification": cty.StringVal("preferred"),
				}),
			},
			expected: []string{disableWebAuthnRoam},
		},
		{
			name:   "webauthn roaming block absent",
			key:    "webauthn_roaming",
			update: updateWebAuthnRoaming,
			blocks: map[string]cty.Value{
				"webauthn_roaming": cty.NullVal(
					schema.InternalMap(NewResource().Schema).CoreConfigSchema().ImpliedType().AttributeTypes()["webauthn_roaming"],
				),
			},
			expected: nil,
		},
		{
			name:   "webauthn platform settings without enabled",
			key:    "webauthn_platform",
			update: updateWebAuthnPlatform,
			blocks: map[string]cty.Value{
				"webauthn_platform": factorBlockValue(t, "webauthn_platform", map[string]cty.Value{
					"relying_party_identifier": cty.StringVal("test.example.com"),
				}),
			},
			expected: []string{
				`PUT /api/v2/guardian/factors/webauthn-platform/settings {"relyingPartyIdentifier":"test.example.com"}`,
			},
		},
		{
			name:   "webauthn platform explicitly enabled",
			key:    "webauthn_platform",
			update: updateWebAuthnPlatform,
			blocks: map[string]cty.Value{
				"webauthn_platform": factorBlockValue(t, "webauthn_platform", map[string]cty.Value{
					"enabled":                  cty.True,
					"override_relying_party":   cty.True,
					"relying_party_identifier": cty.StringVal("test.example.com"),
				}),
			},
			expected: []string{
				`PUT /api/v2/guardian/factors/webauthn-platform {"enabled":true}`,
				`PUT /api/v2/guardian/factors/webauthn-platform/settings {"overrideRelyingParty":true,"relyingPartyIdentifier":"test.example.com"}`,
			},
		},
		{
			name:   "duo settings without enabled",
			key:    "duo",
			update: updateDUO,
			blocks: map[string]cty.Value{
				"duo": factorBlockValue(t, "duo", map[string]cty.Value{
					"hostname": cty.StringVal("api-abcdef.duosecurity.com"),
				}),
			},
			expected: []string{
				`PUT /api/v2/guardian/factors/duo/settings {"host":"api-abcdef.duosecurity.com"}`,
			},
		},
		{
			name:   "duo explicitly disabled",
			key:    "duo",
			update: updateDUO,
			blocks: map[string]cty.Value{
				"duo": factorBlockValue(t, "duo", map[string]cty.Value{
					"enabled":  cty.False,
					"hostname": cty.StringVal("api-abcdef.duosecurity.com"),
				}),
			},
			expected: []string{`PUT /api/v2/guardian/factors/duo {"enabled":false}`},
		},
		{
			name:   "push settings without enabled",
			key:    "push",
			update: updatePush,
			blocks: map[string]cty.Value{
				"push": factorBlockValue(t, "push", map[string]cty.Value{
					"provider": cty.StringVal("guardian"),
				}),
			},
			expected: []string{
				`PUT /api/v2/guardian/factors/push-notification/selected-provider {"provider":"guardian"}`,
			},
		},
		{
			name:   "push explicitly disabled",
			key:    "push",
			update: updatePush,
			blocks: map[string]cty.Value{
				"push": factorBlockValue(t, "push", map[string]cty.Value{
					"enabled":  cty.False,
					"provider": cty.StringVal("guardian"),
				}),
			},
			expected: []string{disablePush},
		},
		{
			name:   "phone message types without enabled",
			key:    "phone",
			update: updatePhoneFactor,
			blocks: map[string]cty.Value{
				"phone": factorBlockValue(t, "phone", map[string]cty.Value{
					"message_types": cty.ListVal([]cty.Value{cty.StringVal("sms")}),
				}),
			},
			expected: []string{
				"GET /api/v2/tenants/settings ",
				`PUT /api/v2/guardian/factors/phone/message-types {"message_types":["sms"]}`,
			},
		},
		{
			name:   "phone explicitly enabled",
			key:    "phone",
			update: updatePhoneFactor,
			blocks: map[string]cty.Value{
				"phone": factorBlockValue(t, "phone", map[string]cty.Value{
					"enabled":       cty.True,
					"message_types": cty.ListVal([]cty.Value{cty.StringVal("voice")}),
				}),
			},
			expected: []string{
				enableSMS,
				"GET /api/v2/tenants/settings ",
				`PUT /api/v2/guardian/factors/phone/message-types {"message_types":["voice"]}`,
			},
		},
		{
			name:   "phone explicitly disabled skips its settings",
			key:    "phone",
			update: updatePhoneFactor,
			blocks: map[string]cty.Value{
				"phone": factorBlockValue(t, "phone", map[string]cty.Value{
					"enabled":       cty.False,
					"message_types": cty.ListVal([]cty.Value{cty.StringVal("sms")}),
				}),
			},
			expected: []string{disableSMS},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			api, calls := recordingAPI(t)
			data := resourceDataWithRawConfig(t, testCase.blocks, testCase.key)

			assert.NoError(t, testCase.update(context.Background(), data, api))
			assert.Equal(t, testCase.expected, *calls)
		})
	}
}

// TestFactorEnabledAttributesAreOptionalAndComputed pins the schema contract the
// unset-`enabled` behavior relies on: without `Computed`, an unset `enabled`
// would keep diffing against the enablement the API reports.
func TestFactorEnabledAttributesAreOptionalAndComputed(t *testing.T) {
	t.Parallel()

	for _, factor := range []string{"phone", "webauthn_roaming", "webauthn_platform", "duo", "push"} {
		enabled := NewResource().Schema[factor].Elem.(*schema.Resource).Schema["enabled"]

		assert.False(t, enabled.Required, "%s.enabled must not be required", factor)
		assert.True(t, enabled.Optional, "%s.enabled must be optional", factor)
		assert.True(t, enabled.Computed, "%s.enabled must be computed", factor)
	}
}
