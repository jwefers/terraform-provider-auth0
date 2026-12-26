package client

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/auth0/go-auth0/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/auth0/terraform-provider-auth0/pkg/config"
)

// issue24Call is one request the fake Management API answered.
type issue24Call struct {
	Method string
	Path   string
	Body   map[string]any
}

// issue24API answers like the Auth0 Management API does for credential payloads: a
// credential carrying no type is refused with "Invalid value", and one with a type
// but no key material with "Missing required property: pem".
func issue24API(t *testing.T, calls *[]issue24Call) *config.Config {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		payload, _ := io.ReadAll(r.Body)
		if len(payload) > 0 {
			require.NoError(t, json.Unmarshal(payload, &body))
		}
		(*calls) = append(*calls, issue24Call{Method: r.Method, Path: r.URL.Path, Body: body})

		credentialPath := strings.HasSuffix(r.URL.Path, "/credentials")

		switch {
		case r.Method == http.MethodPost && credentialPath:
			credentialType, _ := body["credential_type"].(string)
			_, pemConfigured := body["pem"]
			w.Header().Set("Content-Type", "application/json")
			switch {
			case credentialType == "":
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"statusCode":400,"error":"Bad Request","message":"Payload validation error: 'Invalid value \"{params[0]}\"' on property credential_type (The type of credential).","errorCode":"payload_validation_failed"}`))
				return
			case !pemConfigured:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"statusCode":400,"error":"Bad Request","message":"Payload validation error: 'Missing required property: pem' on property pem (The public key).","errorCode":"payload_validation_failed"}`))
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"cred-1","credential_type":"public_key"}`))
		case r.Method == http.MethodGet && credentialPath:
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodGet:
			_, _ = w.Write([]byte(`{"client_id":"test-client-id","app_type":"non_interactive"}`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(server.Close)

	api, err := management.New(strings.TrimPrefix(server.URL, "http://"),
		management.WithStaticToken("test-token"), management.WithInsecure())
	require.NoError(t, err)

	return config.New(api)
}

func credentialPOSTs(calls []issue24Call) []map[string]any {
	var bodies []map[string]any
	for _, call := range calls {
		if call.Method == http.MethodPost && strings.HasSuffix(call.Path, "/credentials") {
			bodies = append(bodies, call.Body)
		}
	}
	return bodies
}

// The map expander serves the rotation paths, which read credential entries out of
// ResourceData. There an attribute the configuration left out reads back as the Go
// zero value, so an empty credential_type means "not stated" and has to resolve to
// the type the block accepts, exactly as expandClientCredential does for entries
// read from the raw configuration.
func TestExpandClientCredentialFromMap_DerivesTheBlockCredentialType(t *testing.T) {
	for _, tc := range []struct {
		name     string
		entry    map[string]interface{}
		expected string
	}{
		{
			name:     "an entry without a type takes the block's type",
			entry:    map[string]interface{}{"pem": "PEM-ONE"},
			expected: "public_key",
		},
		{
			name:     "an entry whose type is the zero value takes the block's type",
			entry:    map[string]interface{}{"credential_type": "", "pem": "PEM-ONE"},
			expected: "public_key",
		},
		{
			name:     "a stated type wins",
			entry:    map[string]interface{}{"credential_type": "cert_subject_dn", "subject_dn": "CN=test"},
			expected: "cert_subject_dn",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credential := expandClientCredentialFromMap(tc.entry, "public_key")

			assert.Equal(t, tc.expected, credential.GetCredentialType())
		})
	}
}

// A credential the configuration states by key material only, added to a client
// this resource already manages. The entry reaches the API with the type the block
// accepts; before, it went out as credential_type "", which the API refuses, and
// the reconcile then repeated that refusal forever.
func TestModifyPrivateKeyJWTCredentials_DerivesTheTypeOfAnAddedCredential(t *testing.T) {
	var calls []issue24Call
	api := issue24API(t, &calls).GetAPI()

	data := diffData(t,
		map[string]interface{}{
			"client_id":             "test-client-id",
			"authentication_method": "private_key_jwt",
		},
		map[string]interface{}{
			"client_id":             "test-client-id",
			"authentication_method": "private_key_jwt",
			"private_key_jwt":       pkjwtBlock(map[string]interface{}{"name": "k1", "pem": "PEM-ONE"}),
		},
	)

	diagnostics := modifyPrivateKeyJWTCredentials(context.Background(), api, data)

	require.False(t, diagnostics.HasError(), "diagnostics: %v", diagnostics)

	bodies := credentialPOSTs(calls)
	require.Len(t, bodies, 1)
	assert.Equal(t, "public_key", bodies[0]["credential_type"])
	assert.Equal(t, "PEM-ONE", bodies[0]["pem"])
	assert.Equal(t, "k1", bodies[0]["name"])
}
