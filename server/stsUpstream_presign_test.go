package main

import (
	"context"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// A GetCallerIdentity URL presigned by the AWS SDK for Go v2 (regional host, session token,
// no X-Amz-Expires) must pass validation unchanged.
func TestSTSUpstream_AcceptsSDKPresignedURL(t *testing.T) {
	client := sts.New(sts.Options{
		Region:      "us-east-1",
		Credentials: credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", "session-token"),
	})
	presigned, err := sts.NewPresignClient(client).PresignGetCallerIdentity(context.Background(), &sts.GetCallerIdentityInput{})
	if err != nil {
		t.Fatalf("presign failed: %v", err)
	}
	if presigned.Method != http.MethodGet {
		t.Fatalf("unexpected method: %s", presigned.Method)
	}

	sts, requests := newFakeSTS(t)
	u := newTestUpstream(sts.URL, "")
	headers := map[string]interface{}{}
	for k, v := range presigned.SignedHeader {
		headers[k] = v[0]
	}
	resp := u.executeUpstreamLogin(context.Background(), map[string]interface{}{
		"iam_http_request_method": presigned.Method,
		"iam_request_url":         b64(presigned.URL),
		"iam_request_headers":     headers,
	})
	if !resp.LoginSucceeded {
		t.Fatalf("SDK presigned URL was rejected: %s (url: %s)", resp.Error.ErrorMessage, presigned.URL)
	}
	if len(*requests) != 1 {
		t.Fatalf("expected 1 STS request, got %d", len(*requests))
	}
}
