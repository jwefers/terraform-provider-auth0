package action

import (
	"context"
	"testing"
	"time"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
	"github.com/hashicorp/terraform-plugin-sdk/v2/terraform"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestActionModuleDiffEmptyWhenUnchanged plans an auth0_action module whose
// configuration matches the module returned by the API. The API re-stamps
// every secret with a fresh updated_at on each read, so the secrets set must
// not store that timestamp: a computed attribute nested in a set changes the
// set element hash and every plan then reports an update. For a published
// module such an update rewrites the draft and publishes a new immutable
// version on every call.
func TestActionModuleDiffEmptyWhenUnchanged(t *testing.T) {
	moduleID := "6c1f9d64-2c4f-4d1e-9f3a-3b5f5f7f9a11"
	versionID := "0f2a7f4c-1f5b-4b2a-9e10-4f2b1c6d3e5a"
	code := "module.exports = { greet: function() { return \"hi\"; } };\n"
	updatedAt := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

	config := map[string]interface{}{
		"name": "my-module",
		"code": code,
		"dependencies": []interface{}{
			map[string]interface{}{"name": "lodash", "version": "4.17.21"},
		},
		"secrets": []interface{}{
			map[string]interface{}{"name": "API_KEY", "value": "secret-value"},
		},
		"publish": true,
	}

	resource := NewModuleResource()

	state := schema.TestResourceDataRaw(t, resource.Schema, config)
	state.SetId(moduleID)
	require.NoError(t, state.Set("version_id", versionID))

	// Simulate the read that follows an update: it carries a newer secret
	// timestamp than anything seen before.
	require.NoError(t, flattenActionModule(state, &management.GetActionModuleResponseContent{
		ID:   management.String(moduleID),
		Name: management.String("my-module"),
		Code: management.String(code),
		Dependencies: []*management.ActionModuleDependency{
			{Name: management.String("lodash"), Version: management.String("4.17.21")},
		},
		Secrets: []*management.ActionModuleSecret{
			{Name: management.String("API_KEY"), UpdatedAt: &updatedAt},
		},
	}))

	instanceDiff, err := schema.InternalMap(resource.Schema).Diff(
		context.Background(),
		state.State(),
		terraform.NewResourceConfigRaw(config),
		resource.CustomizeDiff,
		nil,
		false,
	)
	require.NoError(t, err)

	if instanceDiff != nil {
		assert.True(t, instanceDiff.Empty(), "expected an empty plan, got: %s", instanceDiff.GoString())
	}
}
