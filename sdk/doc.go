// Package sdk is the Go client for aws-auth-jwt. It exchanges the caller's AWS identity
// (a signed, never executed sts:GetCallerIdentity request) for a JWT issued by an
// aws-auth-jwt server. With [WithKubernetesTokenFile], a projected Kubernetes service
// account token is exchanged instead.
//
// There are two levels:
//
//   - [Login] logs in once and returns the token.
//   - [TokenSource] caches the token, refreshes it before it expires and is safe for
//     concurrent use. [TokenSource.Transport] and [TokenSource.OAuth2] plug it into an
//     [net/http.Client].
//
// AWS credentials are resolved through the default AWS credential chain (environment,
// shared config and SSO, IRSA, EKS Pod Identity, ECS and EC2 roles), unless
// [WithAWSConfig] or [WithCredentials] is given.
//
// The package only obtains tokens. To verify them, fetch the server's JWKS
// (/.well-known/jwks.json) with a JOSE library such as github.com/go-jose/go-jose.
package sdk
