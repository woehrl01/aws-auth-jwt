package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hashicorp/vault/sdk/logical"
	log "github.com/sirupsen/logrus"
)

const fakeCallerIdentity = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:iam::123456789012:user/alice</Arn>
    <UserId>AIDAJQABLZS4A3QDU576Q</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>1</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>`

// newTestVaultUpstream returns the real vault upstream, with STS pointed at a fake
// that accepts every request, and a counter of STS calls.
func newTestVaultUpstream(t *testing.T, iamServerID string) (*vaultUpstream, *atomic.Int32) {
	t.Helper()
	var stsCalls atomic.Int32
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stsCalls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(fakeCallerIdentity))
	}))
	t.Cleanup(sts.Close)

	settings.iamServerID = iamServerID
	t.Cleanup(func() { settings.iamServerID = "" })
	u := NewVaultUpstream()

	// keep the configured server id but send STS calls to the fake
	entry, err := u.storage.Get(context.Background(), "config/client")
	if err != nil || entry == nil {
		t.Fatalf("config/client missing: %v", err)
	}
	config := map[string]interface{}{}
	if err := json.Unmarshal(entry.Value, &config); err != nil {
		t.Fatal(err)
	}
	if config["iam_server_id_header_value"] != iamServerID {
		t.Fatalf("unexpected iam_server_id_header_value: %v", config["iam_server_id_header_value"])
	}
	config["sts_endpoint"] = sts.URL
	updated, _ := logical.StorageEntryJSON("config/client", config)
	if err := u.storage.Put(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	return u, &stsCalls
}

// loginRequest builds request data like the client does. The signature is not
// checked by the fake STS, only which headers are listed as signed.
func loginRequest(headers http.Header) map[string]interface{} {
	signed := []string{}
	for k := range headers {
		signed = append(signed, strings.ToLower(k))
	}
	headers.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260102/us-east-1/sts/aws4_request, SignedHeaders="+strings.Join(signed, ";")+", Signature=abc")
	headersJSON, _ := json.Marshal(headers)
	return map[string]interface{}{
		"iam_http_request_method": http.MethodPost,
		"iam_request_url":         base64.StdEncoding.EncodeToString([]byte("https://sts.amazonaws.com/")),
		"iam_request_body":        base64.StdEncoding.EncodeToString([]byte("Action=GetCallerIdentity&Version=2011-06-15")),
		"iam_request_headers":     base64.StdEncoding.EncodeToString(headersJSON),
	}
}

func TestVaultUpstreamLogin(t *testing.T) {
	logs := captureLogs(t)
	log.SetLevel(log.DebugLevel)
	t.Cleanup(func() { log.SetLevel(log.InfoLevel) })
	u, stsCalls := newTestVaultUpstream(t, "")

	resp := u.executeUpstreamLogin(context.Background(), loginRequest(http.Header{
		"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"},
		"X-Amz-Date":   {"20260102T030405Z"},
	}))
	if !resp.LoginSucceeded {
		t.Fatalf("login failed: %+v", resp.Error)
	}
	if resp.Success.RoleArn != "arn:aws:iam::123456789012:user/alice" || resp.Success.AccountId != "123456789012" || resp.Success.UserId != "AIDAJQABLZS4A3QDU576Q" {
		t.Errorf("unexpected identity: %+v", resp.Success)
	}
	if stsCalls.Load() != 1 {
		t.Errorf("expected one STS call, got %d", stsCalls.Load())
	}
	// the backend logs through the configured logger (requires Setup)
	if !strings.Contains(logs.String(), "submitting caller identity request") {
		t.Errorf("vault backend logs are not forwarded: %s", logs.String())
	}
}

func TestVaultUpstreamIAMServerID(t *testing.T) {
	captureLogs(t)

	cases := []struct {
		name     string
		headers  http.Header
		unsigned bool
		wantOK   bool
	}{
		{name: "missing header", headers: http.Header{"X-Amz-Date": {"20260102T030405Z"}}},
		{name: "wrong header", headers: http.Header{"X-Amz-Date": {"20260102T030405Z"}, "X-Vault-Aws-Iam-Server-Id": {"other"}}},
		{name: "unsigned header", headers: http.Header{"X-Amz-Date": {"20260102T030405Z"}, "X-Vault-Aws-Iam-Server-Id": {"my-server"}}, unsigned: true},
		{name: "correct header", headers: http.Header{"X-Amz-Date": {"20260102T030405Z"}, "X-Vault-Aws-Iam-Server-Id": {"my-server"}}, wantOK: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, stsCalls := newTestVaultUpstream(t, "my-server")
			var data map[string]interface{}
			if tc.unsigned {
				id := tc.headers.Get("X-Vault-Aws-Iam-Server-Id")
				tc.headers.Del("X-Vault-Aws-Iam-Server-Id")
				data = loginRequest(tc.headers)
				tc.headers.Set("X-Vault-Aws-Iam-Server-Id", id)
				headersJSON, _ := json.Marshal(tc.headers)
				data["iam_request_headers"] = base64.StdEncoding.EncodeToString(headersJSON)
			} else {
				data = loginRequest(tc.headers)
			}

			resp := u.executeUpstreamLogin(context.Background(), data)
			if resp.LoginSucceeded != tc.wantOK {
				t.Fatalf("LoginSucceeded = %v, want %v (%+v)", resp.LoginSucceeded, tc.wantOK, resp.Error)
			}
			if !tc.wantOK {
				if !strings.Contains(resp.Error.ErrorMessage, "X-Vault-AWS-IAM-Server-ID") {
					t.Errorf("unexpected error: %s", resp.Error.ErrorMessage)
				}
				if stsCalls.Load() != 0 {
					t.Errorf("rejected requests must not reach STS")
				}
			}
		})
	}
}

func TestVaultUpstreamMalformedResponses(t *testing.T) {
	captureLogs(t)
	cases := []struct {
		name     string
		response *logical.Response
	}{
		{"nil response", nil},
		{"error without message", &logical.Response{Data: map[string]interface{}{"error": 42}}},
		{"identity of wrong type", &logical.Response{Auth: &logical.Auth{InternalData: map[string]interface{}{
			"canonical_arn": 1, "account_id": "123456789012", "client_user_id": "AIDA",
		}}}},
		{"missing identity", &logical.Response{Auth: &logical.Auth{InternalData: map[string]interface{}{}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := &vaultUpstream{handleRequest: func(context.Context, *logical.Request) (*logical.Response, error) {
				return tc.response, nil
			}}
			resp := u.executeUpstreamLogin(context.Background(), map[string]interface{}{})
			if resp.LoginSucceeded {
				t.Errorf("malformed response must not succeed")
			}
		})
	}
}
