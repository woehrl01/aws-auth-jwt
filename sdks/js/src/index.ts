/**
 * Client for aws-auth-jwt: exchanges the caller's AWS identity or Kubernetes service
 * account token for a JWT.
 *
 * This package only obtains tokens. Services receiving them must verify them against the
 * server's JWKS (`/.well-known/jwks.json`).
 *
 * @packageDocumentation
 */
export { CredentialsError, LoginError } from "./errors.js";
export {
  DEFAULT_AUDIENCE,
  DEFAULT_KUBERNETES_TOKEN_FILE,
  type Fetch,
  login,
  type LoginCallOptions,
  type LoginOptions,
} from "./login.js";
export { TokenSource, type TokenSourceOptions } from "./source.js";
export { Token } from "./token.js";
