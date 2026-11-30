package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const callerIdentityResponse = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>arn:aws:sts::123456789012:assumed-role/my-role/my-session</Arn>
    <UserId>AROAEXAMPLE:my-session</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata><RequestId>abc</RequestId></ResponseMetadata>
</GetCallerIdentityResponse>`

type capturedRequest struct {
	method, requestURI, host, body string
	headers                        http.Header
}

func newFakeSTS(t *testing.T, statuses ...int) (*httptest.Server, *[]capturedRequest) {
	t.Helper()
	var requests []capturedRequest
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, capturedRequest{r.Method, r.RequestURI, r.Host, string(body), r.Header.Clone()})
		status := http.StatusOK
		if n := int(calls.Add(1)); n <= len(statuses) {
			status = statuses[n-1]
		}
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(status)
		if status == http.StatusOK {
			w.Write([]byte(callerIdentityResponse))
		} else {
			w.Write([]byte("<ErrorResponse/>"))
		}
	}))
	t.Cleanup(server.Close)
	return server, &requests
}

func newTestUpstream(endpoint, serverId string) *stsUpstream {
	u := NewSTSUpstream(serverId)
	u.endpoint = endpoint
	u.retryWaitMin = time.Millisecond
	return u
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func loginData(headers map[string][]string) map[string]interface{} {
	if headers == nil {
		headers = map[string][]string{
			"Authorization": {"AWS4-HMAC-SHA256 Credential=AKID/20260102/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=abc"},
			"X-Amz-Date":    {"20260102T030405Z"},
			"Content-Type":  {"application/x-www-form-urlencoded; charset=utf-8"},
		}
	}
	headersJson, _ := json.Marshal(headers)
	return map[string]interface{}{
		"iam_http_request_method": "POST",
		"iam_request_url":         b64("https://sts.amazonaws.com/"),
		"iam_request_body":        b64("Action=GetCallerIdentity&Version=2011-06-15"),
		"iam_request_headers":     b64(string(headersJson)),
		"role":                    "my-audience",
	}
}

func TestSTSUpstream_SuccessfulLogin(t *testing.T) {
	sts, requests := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "")

	resp := u.executeUpstreamLogin(context.Background(), loginData(nil))
	if !resp.LoginSucceeded {
		t.Fatalf("login failed: %s", resp.Error.ErrorMessage)
	}

	want := UpstreamResponseSuccess{
		DisplayName: "my-role/my-session",
		RoleArn:     "arn:aws:iam::123456789012:role/my-role",
		AccountId:   "123456789012",
		UserId:      "AROAEXAMPLE",
	}
	if *resp.Success != want {
		t.Errorf("unexpected response: %+v", *resp.Success)
	}

	if len(*requests) != 1 {
		t.Fatalf("expected 1 STS request, got %d", len(*requests))
	}
	got := (*requests)[0]
	if got.method != "POST" || got.requestURI != "/" || got.body != "Action=GetCallerIdentity&Version=2011-06-15" {
		t.Errorf("unexpected STS request: %+v", got)
	}
	// The Host header must be the one the client signed for, not the endpoint host.
	if got.host != "sts.amazonaws.com" {
		t.Errorf("unexpected host: %s", got.host)
	}
	if got.headers.Get("X-Amz-Date") != "20260102T030405Z" || !strings.HasPrefix(got.headers.Get("Authorization"), "AWS4-HMAC-SHA256") {
		t.Errorf("signed headers were not forwarded: %v", got.headers)
	}
}

func TestSTSUpstream_IgnoresClientHost(t *testing.T) {
	sts, requests := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "")

	data := loginData(nil)
	data["iam_request_url"] = b64("https://attacker.example.com/")
	resp := u.executeUpstreamLogin(context.Background(), data)
	if !resp.LoginSucceeded {
		t.Fatalf("login failed: %s", resp.Error.ErrorMessage)
	}
	// The request still went to the configured endpoint (our fake STS).
	if len(*requests) != 1 {
		t.Fatalf("expected request to configured endpoint")
	}
}

func TestSTSUpstream_RetriesServerErrors(t *testing.T) {
	sts, requests := newFakeSTS(t, http.StatusServiceUnavailable, http.StatusTooManyRequests)
	u := newTestUpstream(sts.URL, "")

	resp := u.executeUpstreamLogin(context.Background(), loginData(nil))
	if !resp.LoginSucceeded {
		t.Fatalf("login failed: %s", resp.Error.ErrorMessage)
	}
	if len(*requests) != 3 {
		t.Errorf("expected 3 STS requests, got %d", len(*requests))
	}
}

func TestSTSUpstream_GivesUpAfterMaxRetries(t *testing.T) {
	sts, requests := newFakeSTS(t, 500, 500, 500, 500, 500)
	u := newTestUpstream(sts.URL, "")

	resp := u.executeUpstreamLogin(context.Background(), loginData(nil))
	if resp.LoginSucceeded {
		t.Fatalf("expected login to fail")
	}
	if len(*requests) != stsMaxRetries+1 {
		t.Errorf("expected %d STS requests, got %d", stsMaxRetries+1, len(*requests))
	}
}

func TestSTSUpstream_DoesNotRetryClientErrors(t *testing.T) {
	sts, requests := newFakeSTS(t, http.StatusForbidden)
	u := newTestUpstream(sts.URL, "")

	resp := u.executeUpstreamLogin(context.Background(), loginData(nil))
	if resp.LoginSucceeded {
		t.Fatalf("expected login to fail")
	}
	if !strings.Contains(resp.Error.ErrorMessage, "403") {
		t.Errorf("unexpected error: %s", resp.Error.ErrorMessage)
	}
	if len(*requests) != 1 {
		t.Errorf("expected 1 STS request, got %d", len(*requests))
	}
}

func TestSTSUpstream_RejectsInvalidRequests(t *testing.T) {
	sts, requests := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "")

	tests := map[string]func(map[string]interface{}){
		"missing method":     func(d map[string]interface{}) { delete(d, "iam_http_request_method") },
		"unsupported method": func(d map[string]interface{}) { d["iam_http_request_method"] = "PUT" },
		"missing url":        func(d map[string]interface{}) { delete(d, "iam_request_url") },
		"url not base64":     func(d map[string]interface{}) { d["iam_request_url"] = "%%%" },
		"query on POST": func(d map[string]interface{}) {
			d["iam_request_url"] = b64("https://sts.amazonaws.com/?Action=AssumeRole")
		},
		"missing body":     func(d map[string]interface{}) { delete(d, "iam_request_body") },
		"other action":     func(d map[string]interface{}) { d["iam_request_body"] = b64("Action=AssumeRole&Version=2011-06-15") },
		"extra body param": func(d map[string]interface{}) { d["iam_request_body"] = b64("Action=GetCallerIdentity&RoleArn=x") },
		"missing headers":  func(d map[string]interface{}) { delete(d, "iam_request_headers") },
		"invalid headers":  func(d map[string]interface{}) { d["iam_request_headers"] = b64("not json") },
		"disallowed amz header": func(d map[string]interface{}) {
			d["iam_request_headers"] = map[string]interface{}{"Authorization": "x", "X-Amz-Evil": "1"}
		},
		"GET with other action": func(d map[string]interface{}) {
			d["iam_http_request_method"] = "GET"
			d["iam_request_url"] = b64("https://sts.amazonaws.com/?Action=AssumeRole")
		},
		"GET with disallowed amz query": func(d map[string]interface{}) {
			d["iam_http_request_method"] = "GET"
			d["iam_request_url"] = b64("https://sts.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Evil=1")
		},
	}

	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			data := loginData(nil)
			mutate(data)
			if resp := u.executeUpstreamLogin(context.Background(), data); resp.LoginSucceeded {
				t.Errorf("expected login to fail")
			}
		})
	}
	if len(*requests) != 0 {
		t.Errorf("invalid requests must not reach STS, got %d requests", len(*requests))
	}
}

func TestSTSUpstream_ServerIdHeader(t *testing.T) {
	sts, _ := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "my-server")

	signed := map[string][]string{
		"Authorization":             {"AWS4-HMAC-SHA256 Credential=AKID/20260102/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date;x-vault-aws-iam-server-id, Signature=abc"},
		"X-Vault-Aws-Iam-Server-Id": {"my-server"},
	}
	if resp := u.executeUpstreamLogin(context.Background(), loginData(signed)); !resp.LoginSucceeded {
		t.Errorf("expected login to succeed: %s", resp.Error.ErrorMessage)
	}

	tests := map[string]map[string][]string{
		"missing header": nil,
		"wrong value": {
			"Authorization":             signed["Authorization"],
			"X-Vault-Aws-Iam-Server-Id": {"other-server"},
		},
		"not signed": {
			"Authorization":             {"AWS4-HMAC-SHA256 Credential=AKID/20260102/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc"},
			"X-Vault-Aws-Iam-Server-Id": {"my-server"},
		},
	}
	for name, headers := range tests {
		t.Run(name, func(t *testing.T) {
			if resp := u.executeUpstreamLogin(context.Background(), loginData(headers)); resp.LoginSucceeded {
				t.Errorf("expected login to fail")
			}
		})
	}
}

func TestSTSUpstream_RejectsNonXMLResponse(t *testing.T) {
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}))
	defer sts.Close()

	if resp := newTestUpstream(sts.URL, "").executeUpstreamLogin(context.Background(), loginData(nil)); resp.LoginSucceeded {
		t.Errorf("expected login to fail")
	}
}

func TestSTSUpstream_DoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Store(true) }))
	defer target.Close()
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer sts.Close()

	if resp := newTestUpstream(sts.URL, "").executeUpstreamLogin(context.Background(), loginData(nil)); resp.LoginSucceeded {
		t.Errorf("expected login to fail")
	}
	if redirected.Load() {
		t.Errorf("redirect was followed")
	}
}

func TestParseHeaders(t *testing.T) {
	inputs := map[string]interface{}{
		"base64 json": b64(`{"Authorization":["a"],"X-Amz-Date":"d"}`),
		"plain json":  `{"Authorization":["a"],"X-Amz-Date":"d"}`,
		"map":         map[string]interface{}{"Authorization": []interface{}{"a"}, "X-Amz-Date": "d"},
	}
	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			headers, err := parseHeaders(input)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if headers.Get("Authorization") != "a" || headers.Get("X-Amz-Date") != "d" {
				t.Errorf("unexpected headers: %v", headers)
			}
		})
	}
	if _, err := parseHeaders(map[string]interface{}{"A": 1.0}); err == nil {
		t.Errorf("expected error for non-string header value")
	}
}

func TestParseIamArn(t *testing.T) {
	tests := []struct {
		arn, canonical, friendlyName string
	}{
		{"arn:aws:iam::123456789012:user/path/to/alice", "arn:aws:iam::123456789012:user/alice", "alice"},
		{"arn:aws:iam::123456789012:role/my-role", "arn:aws:iam::123456789012:role/my-role", "my-role"},
		{"arn:aws:sts::123456789012:assumed-role/my-role/session", "arn:aws:iam::123456789012:role/my-role", "my-role"},
		{"arn:aws-cn:sts::123456789012:assumed-role/my-role/session", "arn:aws-cn:iam::123456789012:role/my-role", "my-role"},
	}
	for _, tt := range tests {
		entity, err := parseIamArn(tt.arn)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", tt.arn, err)
			continue
		}
		if entity.canonicalArn() != tt.canonical || entity.FriendlyName != tt.friendlyName {
			t.Errorf("%s: got %s / %s", tt.arn, entity.canonicalArn(), entity.FriendlyName)
		}
	}

	for _, invalid := range []string{
		"",
		"not:an:arn:at:all:x",
		"arn:aws:s3::123456789012:bucket/x",
		"arn:aws:iam::123456789012:group/x",
		"arn:aws:sts::123456789012:assumed-role/only-role",
		"arn:aws:iam::123456789012:user",
	} {
		if _, err := parseIamArn(invalid); err == nil {
			t.Errorf("%q: expected error", invalid)
		}
	}
}

// recordingTransport answers every request like STS and records where it was sent to.
type recordingTransport struct{ hosts []string }

func (rt *recordingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.hosts = append(rt.hosts, r.URL.Scheme+"://"+r.URL.Host)
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"text/xml"}},
		Body:       io.NopCloser(strings.NewReader(callerIdentityResponse)),
		Request:    r,
	}, nil
}

// Regression test: client controlled iam_request_url values must never change the
// destination of the STS request (e.g. "https:@attacker.example/" concatenated to the
// endpoint becomes "https://sts.amazonaws.com@attacker.example/").
func TestSTSUpstream_ClientURLCannotChangeDestination(t *testing.T) {
	tests := []struct {
		url        string
		wantReject bool
	}{
		{"https:@attacker.example/", true},
		{"https:attacker.example", true},
		{".attacker.example/", true},
		{"attacker.example/", true},
		{"@attacker.example/", true},
		{"/", true},
		{"https://user@attacker.example/", true},
		{"https://sts.amazonaws.com@attacker.example/", true},
		{"//attacker.example/", false},
		{"https://attacker.example/", false},
		{"https://sts.amazonaws.com//attacker.example/", false},
		{"https://sts.amazonaws.com/@attacker.example/", false},
		{"https://sts.amazonaws.com/%2F%2Fattacker.example/", false},
		{"https://sts.amazonaws.com/#@attacker.example/", false},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			rt := &recordingTransport{}
			u := newTestUpstream(defaultSTSEndpoint, "")
			u.httpClient.Transport = rt

			data := loginData(nil)
			data["iam_request_url"] = b64(tt.url)
			resp := u.executeUpstreamLogin(context.Background(), data)

			if tt.wantReject && resp.LoginSucceeded {
				t.Errorf("expected %q to be rejected", tt.url)
			}
			for _, host := range rt.hosts {
				if host != defaultSTSEndpoint {
					t.Errorf("STS request for %q was sent to %s", tt.url, host)
				}
			}
		})
	}
}

// presignedGetLogin builds a login with a presigned GET GetCallerIdentity URL, as sent by
// clients that sign the query string instead of the headers.
func presignedGetLogin(signedHeaders string, headers map[string]interface{}) map[string]interface{} {
	query := "Action=GetCallerIdentity&Version=2011-06-15" +
		"&X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKID%2F20260102%2Fus-east-1%2Fsts%2Faws4_request" +
		"&X-Amz-Date=20260102T030405Z" +
		"&X-Amz-SignedHeaders=" + signedHeaders +
		"&X-Amz-Signature=abc"
	return map[string]interface{}{
		"iam_http_request_method": "GET",
		"iam_request_url":         b64("https://sts.amazonaws.com/?" + query),
		"iam_request_headers":     headers,
	}
}

func TestSTSUpstream_PresignedGetLogin(t *testing.T) {
	sts, requests := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "")

	data := presignedGetLogin("host", map[string]interface{}{"Host": "sts.amazonaws.com"})
	resp := u.executeUpstreamLogin(context.Background(), data)
	if !resp.LoginSucceeded {
		t.Fatalf("login failed: %s", resp.Error.ErrorMessage)
	}
	if resp.Success.RoleArn != "arn:aws:iam::123456789012:role/my-role" {
		t.Errorf("unexpected identity: %+v", resp.Success)
	}

	if len(*requests) != 1 {
		t.Fatalf("expected 1 STS request, got %d", len(*requests))
	}
	got := (*requests)[0]
	if got.method != http.MethodGet || got.body != "" || got.host != "sts.amazonaws.com" {
		t.Errorf("unexpected STS request: %+v", got)
	}
	// The signed query must be forwarded unchanged, as the signature covers it.
	wantURI := "/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKID%2F20260102%2Fus-east-1%2Fsts%2Faws4_request" +
		"&X-Amz-Date=20260102T030405Z&X-Amz-SignedHeaders=host&X-Amz-Signature=abc"
	if got.requestURI != wantURI {
		t.Errorf("query was not forwarded unchanged:\n got %s\nwant %s", got.requestURI, wantURI)
	}
}

func TestSTSUpstream_PresignedGetServerIdHeader(t *testing.T) {
	serverID := map[string]interface{}{"X-Vault-Aws-Iam-Server-Id": "my-server"}
	tests := []struct {
		name          string
		signedHeaders string
		headers       map[string]interface{}
		wantOK        bool
	}{
		{"signed and correct", "host%3Bx-vault-aws-iam-server-id", serverID, true},
		{"missing header", "host%3Bx-vault-aws-iam-server-id", map[string]interface{}{"Host": "sts.amazonaws.com"}, false},
		{"wrong value", "host%3Bx-vault-aws-iam-server-id", map[string]interface{}{"X-Vault-Aws-Iam-Server-Id": "other-server"}, false},
		{"not signed", "host", serverID, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sts, requests := newFakeSTS(t)
			u := newTestUpstream(sts.URL, "my-server")

			resp := u.executeUpstreamLogin(context.Background(), presignedGetLogin(tt.signedHeaders, tt.headers))
			if resp.LoginSucceeded != tt.wantOK {
				t.Fatalf("LoginSucceeded = %v, want %v (%+v)", resp.LoginSucceeded, tt.wantOK, resp.Error)
			}
			if !tt.wantOK {
				if !strings.Contains(resp.Error.ErrorMessage, iamServerIdHeader) {
					t.Errorf("unexpected error: %s", resp.Error.ErrorMessage)
				}
				if len(*requests) != 0 {
					t.Errorf("rejected requests must not reach STS, got %d requests", len(*requests))
				}
			}
		})
	}
}

// X-Amz-Expires would let a presigned login (and its replay window) be valid for up to 7 days,
// so it is rejected with any value, before reaching STS.
func TestSTSUpstream_RejectsPresignExpiry(t *testing.T) {
	for _, expires := range []string{"1", "900", "3600", "604800"} {
		t.Run(expires, func(t *testing.T) {
			sts, requests := newFakeSTS(t)
			u := newTestUpstream(sts.URL, "")

			data := presignedGetLogin("host", map[string]interface{}{"Host": "sts.amazonaws.com"})
			data["iam_request_url"] = b64("https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15" +
				"&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20260102T030405Z&X-Amz-Expires=" + expires +
				"&X-Amz-SignedHeaders=host&X-Amz-Signature=abc")
			resp := u.executeUpstreamLogin(context.Background(), data)
			if resp.LoginSucceeded {
				t.Fatalf("expected X-Amz-Expires=%s to be rejected", expires)
			}
			if !strings.Contains(resp.Error.ErrorMessage, "X-Amz-Expires") {
				t.Errorf("unexpected error: %s", resp.Error.ErrorMessage)
			}
			if len(*requests) != 0 {
				t.Errorf("rejected requests must not reach STS")
			}
		})
	}
}

func TestSTSUpstream_RejectsExpiresHeader(t *testing.T) {
	sts, requests := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "")

	data := loginData(map[string][]string{
		"Authorization": {"AWS4-HMAC-SHA256 Credential=AKID/20260102/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc"},
		"X-Amz-Expires": {"900"},
	})
	if resp := u.executeUpstreamLogin(context.Background(), data); resp.LoginSucceeded {
		t.Errorf("expected X-Amz-Expires header to be rejected")
	}
	if len(*requests) != 0 {
		t.Errorf("rejected requests must not reach STS")
	}
}

// A second, unsigned Authorization header must not satisfy the server id check.
func TestSTSUpstream_RejectsMultipleAuthorizationHeaders(t *testing.T) {
	sts, requests := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "my-server")

	data := loginData(map[string][]string{
		"Authorization": {
			"AWS4-HMAC-SHA256 Credential=AKID/20260102/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=abc",
			"SignedHeaders=x-vault-aws-iam-server-id",
		},
		"X-Amz-Date":                {"20260102T030405Z"},
		"Content-Type":              {"application/x-www-form-urlencoded; charset=utf-8"},
		"X-Vault-Aws-Iam-Server-Id": {"my-server"},
	})
	if resp := u.executeUpstreamLogin(context.Background(), data); resp.LoginSucceeded {
		t.Fatal("expected multiple Authorization headers to be rejected")
	}
	if len(*requests) != 0 {
		t.Errorf("rejected requests must not reach STS")
	}
}

// A repeated X-Amz-SignedHeaders parameter could make the server id check read a different
// value than the one STS verifies.
func TestSTSUpstream_RejectsRepeatedPresignParams(t *testing.T) {
	sts, requests := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "my-server")

	data := presignedGetLogin("host%3Bx-vault-aws-iam-server-id",
		map[string]interface{}{"X-Vault-Aws-Iam-Server-Id": "my-server"})
	raw, _ := base64.StdEncoding.DecodeString(data["iam_request_url"].(string))
	data["iam_request_url"] = b64(string(raw) + "&X-Amz-SignedHeaders=host")
	resp := u.executeUpstreamLogin(context.Background(), data)
	if resp.LoginSucceeded {
		t.Fatal("expected a repeated X-Amz-SignedHeaders to be rejected")
	}
	if len(*requests) != 0 {
		t.Errorf("rejected requests must not reach STS")
	}
}

// Network errors of a presigned GET login must not log the signature or the session token.
func TestSTSUpstream_NetworkErrorRedactsQuery(t *testing.T) {
	sts, _ := newFakeSTS(t)
	endpoint := sts.URL
	sts.Close() // connection refused

	u := newTestUpstream(endpoint, "")
	data := presignedGetLogin("host", map[string]interface{}{"Host": "sts.amazonaws.com"})
	raw, _ := base64.StdEncoding.DecodeString(data["iam_request_url"].(string))
	data["iam_request_url"] = b64(string(raw) + "&X-Amz-Security-Token=SECRETTOKEN")
	resp := u.executeUpstreamLogin(context.Background(), data)
	if resp.LoginSucceeded {
		t.Fatal("expected the login to fail")
	}
	if !strings.Contains(resp.Error.ErrorMessage, "connection refused") {
		t.Fatalf("expected the network error in the message, got: %s", resp.Error.ErrorMessage)
	}
	for _, secret := range []string{"SECRETTOKEN", "X-Amz-Signature"} {
		if strings.Contains(resp.Error.ErrorMessage, secret) {
			t.Errorf("error leaks %q: %s", secret, resp.Error.ErrorMessage)
		}
	}
}
