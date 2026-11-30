package main

import (
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var credentialRegexp = regexp.MustCompile(`Credential=([A-Z0-9]+)/`)

// unverifiedAccountID derives the AWS account from the access key id of the signed
// STS request, without contacting AWS, "" if the key id contains none (e.g. access
// keys created before 2019). The value is claimed by the client: it is only used
// for the policy's precheck and verified against the STS response.
func unverifiedAccountID(requestData map[string]interface{}) string {
	return accountFromAccessKeyID(unverifiedAccessKeyID(requestData))
}

// awsPrecheckInput is the AWS specific precheck input.
func awsPrecheckInput(account string) map[string]interface{} {
	return map[string]interface{}{"aws": map[string]interface{}{
		"account_id":       account,
		"account_id_known": account != "",
	}}
}

// unverifiedAccessKeyID returns the access key id from the Authorization header,
// or from X-Amz-Credential of a presigned URL, "" if there is none.
func unverifiedAccessKeyID(requestData map[string]interface{}) string {
	if headers, err := parseHeaders(requestData["iam_request_headers"]); err == nil {
		if m := credentialRegexp.FindStringSubmatch(headers.Get("Authorization")); m != nil {
			return m[1]
		}
	}
	if rawURL, err := decodeBase64Field(requestData, "iam_request_url"); err == nil {
		if u, err := url.Parse(rawURL); err == nil {
			if credential := u.Query().Get("X-Amz-Credential"); credential != "" {
				return strings.SplitN(credential, "/", 2)[0]
			}
		}
	}
	return ""
}

// accountFromAccessKeyID decodes the account id AWS encodes in access key ids
// (AKIA... / ASIA...) since 2019: after the four character prefix, the base32
// decoded key id starts with a flag bit followed by the account id in bits 1-39 of
// the first six bytes. Returns "" for other key ids.
func accountFromAccessKeyID(keyID string) string {
	if len(keyID) != 20 || (!strings.HasPrefix(keyID, "AKIA") && !strings.HasPrefix(keyID, "ASIA")) {
		return ""
	}
	decoded, err := base32.StdEncoding.DecodeString(keyID[4:])
	if err != nil || decoded[0]&0x80 == 0 {
		return ""
	}
	var buf [8]byte
	copy(buf[2:], decoded[:6])
	return fmt.Sprintf("%012d", (binary.BigEndian.Uint64(buf[:])&0x7fffffffff80)>>7)
}
