package main

import (
	"encoding/base64"
	"testing"
)

// testKeyID123456789012 is an access key id encoding the account 123456789012.
const testKeyID123456789012 = "ASIARZPUZDIKCU6KCXTX"

func TestAccountFromAccessKeyID(t *testing.T) {
	for keyID, want := range map[string]string{
		// published example of the encoding
		"ASIAQNZGKIQY56JQ7WML": "029608264753",
		testKeyID123456789012:  "123456789012",
		// AWS documentation example, created before the account was encoded
		"AKIAIOSFODNN7EXAMPLE": accountNotSet,
		// random key ids of an emulator: invalid base32, flag bit not set
		"AKIA6D16EYF2CDMPH5YF": accountNotSet,
		"AKIANR775MCXKMWPIQA3": accountNotSet,
		"AKIDEXAMPLE":          accountNotSet,
		"AROARZPUZDIKCU6KCXTX": accountNotSet, // not an access key id
		"":                     accountNotSet,
	} {
		if got := accountFromAccessKeyID(keyID); got != want {
			t.Errorf("accountFromAccessKeyID(%q) = %q, want %q", keyID, got, want)
		}
	}
}

func TestUnverifiedAccountID(t *testing.T) {
	authorization := "AWS4-HMAC-SHA256 Credential=" + testKeyID123456789012 + "/20261130/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc"
	headersJSON := `{"Authorization": ["` + authorization + `"]}`
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

	for name, tc := range map[string]struct {
		requestData map[string]interface{}
		want        string
	}{
		"base64 headers":  {map[string]interface{}{"iam_request_headers": b64(headersJSON)}, "123456789012"},
		"headers object":  {map[string]interface{}{"iam_request_headers": map[string]interface{}{"authorization": authorization}}, "123456789012"},
		"presigned URL":   {map[string]interface{}{"iam_request_url": b64("https://sts.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Credential=" + testKeyID123456789012 + "%2F20261130%2Fus-east-1%2Fsts%2Faws4_request")}, "123456789012"},
		"no credential":   {map[string]interface{}{"iam_request_headers": b64(`{"Content-Type": "x"}`)}, accountNotSet},
		"invalid headers": {map[string]interface{}{"iam_request_headers": 1}, accountNotSet},
		"empty":           {map[string]interface{}{}, accountNotSet},
	} {
		t.Run(name, func(t *testing.T) {
			if got := unverifiedAccountID(tc.requestData); got != tc.want {
				t.Errorf("unverifiedAccountID = %q, want %q", got, tc.want)
			}
		})
	}
}
