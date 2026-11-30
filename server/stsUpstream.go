package main

// Validates AWS IAM logins by forwarding a client-signed sts:GetCallerIdentity request to AWS STS.
// The checks are ported from the Vault AWS auth method (builtin/credential/aws/path_login.go) so that
// the request format stays compatible with existing Vault clients.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	defaultSTSEndpoint = "https://sts.amazonaws.com"
	iamServerIdHeader  = "X-Vault-AWS-IAM-Server-ID"
	amzHeaderPrefix    = "X-Amz-"
	amzSignedHeaders   = "X-Amz-SignedHeaders"

	stsMaxRetries      = 3
	stsRetryWaitMin    = 500 * time.Millisecond
	stsRequestTimeout  = 10 * time.Second
	stsMaxResponseSize = 1 << 20
)

// Only these X-Amz-* headers may be forwarded to STS, see vault builtin/credential/aws/backend.go.
// X-Amz-Expires is deliberately not allowed: it would let the signer extend the validity of a
// presigned GET login (and so the replay window of a captured one) to up to 7 days, instead of
// the ~15 minutes STS accepts other signed requests for.
var allowedSTSRequestHeaders = []string{
	"X-Amz-Algorithm",
	"X-Amz-Content-Sha256",
	"X-Amz-Credential",
	"X-Amz-Date",
	"X-Amz-Security-Token",
	"X-Amz-Signature",
	amzSignedHeaders,
	"X-Amz-User-Agent",
}

var signedHeadersRegexp = regexp.MustCompile(".*SignedHeaders=([^,]+)")

type stsUpstream struct {
	endpoint            string
	serverIdHeaderValue string
	httpClient          *http.Client
	retryWaitMin        time.Duration
}

func NewSTSUpstream(serverIdHeaderValue string) *stsUpstream {
	return &stsUpstream{
		endpoint:            defaultSTSEndpoint,
		serverIdHeaderValue: serverIdHeaderValue,
		retryWaitMin:        stsRetryWaitMin,
		httpClient: &http.Client{
			Timeout: stsRequestTimeout,
			// Never follow redirects, we only want to talk to STS.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (u *stsUpstream) executeUpstreamLogin(ctx context.Context, requestData map[string]interface{}) UpstreamResponse {
	defer measureTime(stsBackendDuration)()

	success, err := u.login(ctx, requestData)
	if err != nil {
		return UpstreamResponse{
			LoginSucceeded: false,
			Error:          &UpstreamResponseError{ErrorMessage: err.Error()},
		}
	}
	return UpstreamResponse{LoginSucceeded: true, Success: success}
}

func (u *stsUpstream) login(ctx context.Context, requestData map[string]interface{}) (*UpstreamResponseSuccess, error) {
	method, _ := requestData["iam_http_request_method"].(string)
	if method == "" {
		return nil, errors.New("missing iam_http_request_method")
	}
	if method != http.MethodGet && method != http.MethodPost {
		return nil, errors.New("invalid iam_http_request_method; currently only 'GET' and 'POST' are supported")
	}

	rawUrl, err := decodeBase64Field(requestData, "iam_request_url")
	if err != nil {
		return nil, err
	}
	if rawUrl == "" {
		return nil, errors.New("missing iam_request_url")
	}
	parsedUrl, err := url.Parse(rawUrl)
	if err != nil {
		return nil, errors.New("error parsing iam_request_url")
	}
	if err := validateLoginIamRequestUrl(method, parsedUrl); err != nil {
		return nil, err
	}

	body, err := decodeBase64Field(requestData, "iam_request_body")
	if err != nil {
		return nil, err
	}
	if body == "" && method != http.MethodGet {
		return nil, errors.New("missing iam_request_body which is required for POST requests")
	}
	if err := validateLoginIamRequestBody(body); err != nil {
		return nil, err
	}

	headers, err := parseHeaders(requestData["iam_request_headers"])
	if err != nil {
		return nil, err
	}
	if len(headers) == 0 {
		return nil, errors.New("missing iam_request_headers")
	}

	if u.serverIdHeaderValue != "" {
		if err := validateServerIdHeader(method, headers, parsedUrl, u.serverIdHeaderValue); err != nil {
			return nil, fmt.Errorf("error validating %s header: %w", iamServerIdHeader, err)
		}
	}
	if err := validateAllowedSTSHeaders(headers); err != nil {
		return nil, err
	}
	if method == http.MethodGet {
		if err := validateAllowedSTSQueryValues(parsedUrl.Query()); err != nil {
			return nil, err
		}
	}

	log.WithField("endpoint", u.endpoint).Debug("Submitting caller identity request")
	callerID, err := u.submitCallerIdentityRequest(ctx, method, parsedUrl, body, headers)
	if err != nil {
		return nil, fmt.Errorf("error making upstream request: %w", err)
	}

	entity, err := parseIamArn(callerID.Arn)
	if err != nil {
		return nil, fmt.Errorf("error parsing arn %q: %w", callerID.Arn, err)
	}

	displayName := entity.FriendlyName
	if entity.Type == "assumed-role" {
		displayName = entity.FriendlyName + "/" + entity.SessionInfo
	}

	return &UpstreamResponseSuccess{
		DisplayName: displayName,
		RoleArn:     entity.canonicalArn(),
		AccountId:   entity.AccountNumber,
		// "userID:SessionID" for assumed roles, "userID" for IAM users
		UserId: strings.Split(callerID.UserId, ":")[0],
	}, nil
}

func decodeBase64Field(requestData map[string]interface{}, key string) (string, error) {
	value, _ := requestData[key].(string)
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return "", fmt.Errorf("failed to base64 decode %s", key)
	}
	return string(decoded), nil
}

// parseHeaders accepts the header formats sent by Vault clients: a JSON object, or a string
// containing a JSON object, optionally base64 encoded.
func parseHeaders(raw interface{}) (http.Header, error) {
	var obj map[string]interface{}
	switch v := raw.(type) {
	case nil:
		return http.Header{}, nil
	case map[string]interface{}:
		obj = v
	case string:
		data := []byte(v)
		if decoded, err := base64.StdEncoding.DecodeString(v); err == nil {
			data = decoded
		}
		if err := json.Unmarshal(data, &obj); err != nil {
			return nil, errors.New("iam_request_headers is not a valid JSON object")
		}
	default:
		return nil, errors.New("iam_request_headers has an unsupported type")
	}

	headers := http.Header{}
	for key, value := range obj {
		switch v := value.(type) {
		case string:
			headers.Add(key, v)
		case []interface{}:
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return nil, fmt.Errorf("received non-string value for header %s", key)
				}
				headers.Add(key, s)
			}
		default:
			return nil, fmt.Errorf("received non-string value for header %s", key)
		}
	}
	return headers, nil
}

func validateLoginIamRequestUrl(method string, parsedUrl *url.URL) error {
	// Only absolute URLs with a host and an absolute path are accepted. Opaque ("https:@evil/")
	// or relative ("evil/") URLs could otherwise change the destination of the STS request.
	if parsedUrl.Opaque != "" || parsedUrl.Host == "" || parsedUrl.User != nil {
		return errors.New("iam_request_url must be an absolute URL with a host")
	}
	if parsedUrl.Path != "" && !strings.HasPrefix(parsedUrl.Path, "/") {
		return errors.New("iam_request_url must have an absolute path")
	}

	switch method {
	case http.MethodGet:
		actions := parsedUrl.Query()["Action"]
		if len(actions) == 0 {
			return errors.New("no action found in request")
		}
		if len(actions) != 1 {
			return errors.New("found multiple actions")
		}
		if actions[0] != "GetCallerIdentity" {
			return fmt.Errorf("unexpected action parameter, %s", actions[0])
		}
		return nil
	case http.MethodPost:
		if parsedUrl.RawQuery != "" {
			return errors.New("query parameters are not allowed for POST requests")
		}
		return nil
	default:
		return fmt.Errorf("unsupported method, %s", method)
	}
}

func validateLoginIamRequestBody(body string) error {
	errBodyNotValid := errors.New("iam_request_body must have 'Action=GetCallerIdentity'")
	qs, err := url.ParseQuery(body)
	if err != nil {
		return err
	}
	for k, v := range qs {
		switch k {
		case "Action":
			if len(v) != 1 || v[0] != "GetCallerIdentity" {
				return errBodyNotValid
			}
		case "Version":
		default:
			return errBodyNotValid
		}
	}
	return nil
}

func validateAllowedSTSHeaders(headers http.Header) error {
	// A signed request has exactly one Authorization header. More than one would let the
	// SignedHeaders check below read a value that isn't the signature STS verifies.
	if len(headers.Values("Authorization")) > 1 {
		return errors.New("multiple Authorization headers")
	}
	for k, v := range headers {
		h := textproto.CanonicalMIMEHeaderKey(k)
		if h == "X-Amz-Signedheaders" {
			h = amzSignedHeaders
		}
		if strings.HasPrefix(h, amzHeaderPrefix) && !slices.Contains(allowedSTSRequestHeaders, h) {
			return errors.New("invalid request header: " + k)
		}
		if strings.HasPrefix(h, amzHeaderPrefix) && len(v) > 1 {
			return errors.New("repeated request header: " + k)
		}
	}
	return nil
}

func validateAllowedSTSQueryValues(params url.Values) error {
	for k := range params {
		h := textproto.CanonicalMIMEHeaderKey(k)
		if h == "X-Amz-Signedheaders" {
			h = amzSignedHeaders
		}
		if strings.HasPrefix(h, amzHeaderPrefix) && !slices.Contains(allowedSTSRequestHeaders, k) {
			return errors.New("invalid request query param: " + k)
		}
		// a repeated parameter could make the server read a different value than STS
		if strings.HasPrefix(h, amzHeaderPrefix) && len(params[k]) > 1 {
			return errors.New("repeated request query param: " + k)
		}
	}
	return nil
}

// validateServerIdHeader makes sure the request was signed for this server, which prevents
// signed login requests created for another service from being replayed here.
func validateServerIdHeader(method string, headers http.Header, parsedUrl *url.URL, requiredValue string) error {
	providedValue := ""
	for k, v := range headers {
		if strings.EqualFold(iamServerIdHeader, k) {
			providedValue = strings.Join(v, ",")
			break
		}
	}
	if providedValue == "" {
		return fmt.Errorf("missing header %q", iamServerIdHeader)
	}
	// The value is not a secret, so no constant time compare is needed.
	if providedValue != requiredValue {
		return fmt.Errorf("expected %q but got %q", requiredValue, providedValue)
	}

	switch method {
	case http.MethodPost:
		authzHeaders, ok := headers["Authorization"]
		if !ok {
			return errors.New("missing Authorization header")
		}
		matches := signedHeadersRegexp.FindStringSubmatch(strings.Join(authzHeaders, ","))
		if len(matches) < 2 {
			return errors.New("server id header wasn't signed")
		}
		return ensureHeaderIsSigned(matches[1], iamServerIdHeader)
	case http.MethodGet:
		return ensureHeaderIsSigned(parsedUrl.Query().Get(amzSignedHeaders), iamServerIdHeader)
	default:
		return fmt.Errorf("unsupported method, %s", method)
	}
}

func ensureHeaderIsSigned(signedHeaders, headerToSign string) error {
	if slices.Contains(strings.Split(signedHeaders, ";"), strings.ToLower(headerToSign)) {
		return nil
	}
	return errors.New("server id header wasn't signed")
}

type getCallerIdentityResponse struct {
	XMLName                 xml.Name                  `xml:"GetCallerIdentityResponse"`
	GetCallerIdentityResult []getCallerIdentityResult `xml:"GetCallerIdentityResult"`
}

type getCallerIdentityResult struct {
	Arn     string `xml:"Arn"`
	UserId  string `xml:"UserId"`
	Account string `xml:"Account"`
}

var errInvalidGetCallerIdentityResponse = errors.New("body of GetCallerIdentity is invalid")

func (u *stsUpstream) buildRequest(ctx context.Context, method string, parsedUrl *url.URL, body string, headers http.Header) (*http.Request, error) {
	// Only the path and query of the client URL are used, the scheme and host always come from
	// the configured STS endpoint. The URL is assembled from parts, never by string concatenation,
	// so client input can't change the destination and the server can't be used as a proxy.
	endpoint, err := url.Parse(u.endpoint)
	if err != nil {
		return nil, err
	}
	target := *endpoint
	target.Path = parsedUrl.Path
	target.RawPath = parsedUrl.RawPath
	target.RawQuery = parsedUrl.RawQuery
	target.Fragment = ""
	if target.Path == "" {
		target.Path = "/"
	}
	if target.Scheme != endpoint.Scheme || target.Host != endpoint.Host || target.User != nil {
		return nil, errors.New("refusing to send STS request to an unexpected destination")
	}

	request, err := http.NewRequestWithContext(ctx, method, target.String(), strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	if request.URL.Host != endpoint.Host {
		return nil, errors.New("refusing to send STS request to an unexpected destination")
	}
	// The signature covers the host the client signed for, so it must be sent unchanged.
	request.Host = parsedUrl.Host
	for k, vals := range headers {
		for _, val := range vals {
			request.Header.Add(k, val)
		}
	}
	return request, nil
}

// redactURLError removes the query from the URL in a *url.Error: for a presigned GET
// login it holds the signature and the session token, which must not end up in logs.
func redactURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		if parsed, parseErr := url.Parse(urlErr.URL); parseErr == nil {
			parsed.RawQuery = ""
			urlErr.URL = parsed.String()
		} else {
			urlErr.URL = ""
		}
	}
	return err
}

func (u *stsUpstream) submitCallerIdentityRequest(ctx context.Context, method string, parsedUrl *url.URL, body string, headers http.Header) (*getCallerIdentityResult, error) {
	var response *http.Response
	wait := u.retryWaitMin
	for attempt := 0; ; attempt++ {
		request, err := u.buildRequest(ctx, method, parsedUrl, body, headers)
		if err != nil {
			return nil, err
		}
		response, err = u.httpClient.Do(request)
		retryable := err != nil || response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500
		if !retryable || attempt >= stsMaxRetries {
			if err != nil {
				return nil, fmt.Errorf("error making request: %w", redactURLError(err))
			}
			break
		}
		if response != nil {
			response.Body.Close()
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		wait *= 2
	}
	defer response.Body.Close()

	if response.Header.Get("Content-Type") != "text/xml" {
		return nil, errInvalidGetCallerIdentityResponse
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, stsMaxResponseSize))
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("received error code %d from STS: %s", response.StatusCode, string(responseBody))
	}
	return parseGetCallerIdentityResponse(string(responseBody))
}

func parseGetCallerIdentityResponse(response string) (*getCallerIdentityResult, error) {
	response = strings.TrimSpace(response)
	if !strings.HasPrefix(response, "<GetCallerIdentityResponse") && !strings.HasPrefix(response, "<?xml") {
		return nil, errInvalidGetCallerIdentityResponse
	}
	var result getCallerIdentityResponse
	if err := xml.NewDecoder(strings.NewReader(response)).Decode(&result); err != nil {
		return nil, errors.New("error parsing STS response")
	}
	if len(result.GetCallerIdentityResult) == 0 {
		return nil, errInvalidGetCallerIdentityResponse
	}
	return &result.GetCallerIdentityResult[0], nil
}

type iamEntity struct {
	Partition     string
	AccountNumber string
	Type          string
	Path          string
	FriendlyName  string
	SessionInfo   string
}

// parseIamArn parses arn:aws:iam::<account_id>:<entity_type>/<Name> and
// arn:aws:sts::<account_id>:assumed-role/<RoleName>/<RoleSessionName>.
func parseIamArn(iamArn string) (*iamEntity, error) {
	var entity iamEntity
	fullParts := strings.Split(iamArn, ":")
	if len(fullParts) != 6 {
		return nil, fmt.Errorf("unrecognized arn: contains %d colon-separated parts, expected 6", len(fullParts))
	}
	if fullParts[0] != "arn" {
		return nil, errors.New("unrecognized arn: does not begin with \"arn:\"")
	}
	entity.Partition = fullParts[1]
	if fullParts[2] != "iam" && fullParts[2] != "sts" {
		return nil, fmt.Errorf("unrecognized service: %v, not one of iam or sts", fullParts[2])
	}
	entity.AccountNumber = fullParts[4]
	parts := strings.Split(fullParts[5], "/")
	if len(parts) < 2 {
		return nil, fmt.Errorf("unrecognized arn: %q contains fewer than 2 slash-separated parts", fullParts[5])
	}
	entity.Type = parts[0]
	entity.Path = strings.Join(parts[1:len(parts)-1], "/")
	entity.FriendlyName = parts[len(parts)-1]
	switch entity.Type {
	case "assumed-role":
		if len(parts) < 3 {
			return nil, fmt.Errorf("unrecognized arn: %q contains fewer than 3 slash-separated parts", fullParts[5])
		}
		// Assumed roles don't have paths
		entity.Path = ""
		entity.FriendlyName = parts[1]
		entity.SessionInfo = parts[2]
	case "user", "role", "instance-profile":
	default:
		return nil, fmt.Errorf("unrecognized principal type: %q", entity.Type)
	}
	return &entity, nil
}

// canonicalArn turns assumed-role ARNs into role ARNs. The role path is dropped, because
// assumed-role ARNs don't contain it.
func (e *iamEntity) canonicalArn() string {
	entityType := e.Type
	if entityType == "assumed-role" {
		entityType = "role"
	}
	return fmt.Sprintf("arn:%s:iam::%s:%s/%s", e.Partition, e.AccountNumber, entityType, e.FriendlyName)
}
