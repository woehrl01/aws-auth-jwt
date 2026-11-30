import { readFile } from "node:fs/promises";
import type { AwsCredentialIdentity, AwsCredentialIdentityProvider } from "@smithy/types";
import { abortable } from "./abort.js";
import { CredentialsError, LoginError } from "./errors.js";
import { signedLoginData } from "./sign.js";
import { parseExpiry, Token } from "./token.js";

/** The audience the server uses when none is requested. */
export const DEFAULT_AUDIENCE = "generic";

/**
 * Where the Helm chart's examples and docs/kubernetes.md mount the projected service
 * account token for aws-auth-jwt, for {@link LoginOptions.kubernetesTokenFile}.
 */
export const DEFAULT_KUBERNETES_TOKEN_FILE = "/var/run/secrets/aws-auth-jwt/token";

const LOGIN_PATH = "/v1/auth/aws/login";
const KUBERNETES_LOGIN_PATH = "/v1/auth/kubernetes/login";
const DEFAULT_TIMEOUT_MS = 30_000;
/** Caps how much of a response is read. */
const MAX_RESPONSE_BYTES = 1 << 20;
/** Caps the response body kept in a LoginError (in UTF-8 bytes, like the Go SDK). */
const MAX_ERROR_MESSAGE = 512;

/** The subset of `fetch` the SDK uses and returns. */
export type Fetch = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

/** Options for {@link login} and {@link TokenSource}. */
export interface LoginOptions {
  /**
   * The requested audience (the token's `aud` claim). Default {@link DEFAULT_AUDIENCE}.
   * It is sent as both `audience` and `role`, so policies written against either keep working.
   */
  audience?: string;
  /**
   * Requested claims. The server's policy sees them as `input.requested.<name>` and decides
   * which ones end up in the token. Names starting with `iam_` and the names `audience`,
   * `role` and `jwt` are reserved.
   */
  claims?: Record<string, string>;
  /**
   * Logs in with the Kubernetes service account token in this file instead of the AWS
   * identity. The token must be a projected service account token issued for the audience
   * the server is configured with (not the default token mounted for the API server). It is
   * read on every login, since the kubelet rotates it. AWS options are ignored. See
   * {@link DEFAULT_KUBERNETES_TOKEN_FILE} for the conventional path.
   */
  kubernetesTokenFile?: string;
  /** Adds the signed X-Vault-AWS-IAM-Server-ID header. Must match the server's IAM_SERVER_ID, if it sets one. */
  iamServerId?: string;
  /**
   * AWS credentials or a credential provider, for example `fromTemporaryCredentials(...)`
   * from `@aws-sdk/credential-providers`. Default: the AWS SDK's default Node.js provider
   * chain. A provider is called on every login, so it should cache (AWS SDK providers do).
   * The region does not matter: the request is always signed for the global STS endpoint
   * in us-east-1. (The default chain's own STS calls, for assume role profiles and web
   * identity, use the configured region, or us-east-1 if there is none.)
   */
  credentials?: AwsCredentialIdentity | AwsCredentialIdentityProvider;
  /**
   * The `fetch` used to call the server. Default `globalThis.fetch`. It is called with
   * `redirect: "manual"`: the SDK follows redirects itself (at most 10) and refuses one from
   * https to http, which would send the signed, replayable login request in plain text. A
   * `fetch` that returns opaque redirect responses (browsers) can't follow redirects.
   */
  fetch?: Fetch;
  /**
   * Timeout of the login request in milliseconds, including redirects and reading the
   * response. Default 30000. 0 disables it. It does not cover resolving AWS credentials;
   * use the call's `signal` for that.
   */
  timeoutMs?: number;
}

/** Per-call options of {@link login}. */
export interface LoginCallOptions extends LoginOptions {
  /** Aborts the login. */
  signal?: AbortSignal;
}

/** Resolves the credential provider; the default chain is loaded lazily. */
export function credentialProvider(
  credentials: LoginOptions["credentials"],
): () => Promise<AwsCredentialIdentityProvider> {
  if (typeof credentials === "function") {
    const p = credentials;
    return async () => p;
  }
  if (credentials) {
    const c = credentials;
    return async () => async () => c;
  }
  let provider: Promise<AwsCredentialIdentityProvider> | undefined;
  return () => {
    provider ??= import("@aws-sdk/credential-provider-node").then(
      (m) => m.defaultProvider(),
      (err: unknown) => {
        provider = undefined;
        throw new CredentialsError(`load the default credential provider: ${message(err)}`, { cause: err });
      },
    );
    return provider;
  };
}

/**
 * Logs in to the aws-auth-jwt server at `addr` (for example `"https://auth.example.com"`)
 * with the caller's AWS identity, or with its Kubernetes service account if
 * {@link LoginOptions.kubernetesTokenFile} is given, and returns the issued token. It does not retry; see
 * {@link LoginError.temporary} and {@link TokenSource}.
 */
export async function login(addr: string, options: LoginCallOptions = {}): Promise<Token> {
  return doLogin(addr, options, credentialProvider(options.credentials), Date.now, options.signal);
}

/** @internal */
export async function doLogin(
  addr: string,
  options: LoginOptions,
  provider: () => Promise<AwsCredentialIdentityProvider>,
  now: () => number,
  signal: AbortSignal | undefined,
): Promise<Token> {
  const k8sFile = options.kubernetesTokenFile;
  const endpoint = loginURL(addr, k8sFile ? KUBERNETES_LOGIN_PATH : LOGIN_PATH);
  validateClaims(options.claims);
  signal?.throwIfAborted();

  let data: Record<string, string>;
  if (k8sFile) {
    data = { jwt: await abortable(readKubernetesToken(k8sFile), signal) };
  } else {
    // a stalled provider must not hold up an aborted login; the provider call itself is
    // left running. timeoutMs only covers the request, like the Go SDK's HTTP timeout.
    const credentials = await abortable(resolveCredentials(provider), signal);
    signal?.throwIfAborted();
    data = await signedLoginData(credentials, new Date(now()), options.iamServerId);
  }
  signal?.throwIfAborted();
  Object.assign(data, options.claims);
  // the server derives aud from audience, falling back to role, and rejects differing
  // values; old servers and policies only know role
  const audience = options.audience ?? DEFAULT_AUDIENCE;
  data["audience"] = audience;
  data["role"] = audience;

  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const timeout = timeoutMs > 0 ? AbortSignal.timeout(timeoutMs) : undefined;
  const fetchFn = options.fetch ?? globalThis.fetch;

  let resp: Response;
  try {
    resp = await fetchFollowingRedirects(fetchFn, endpoint, JSON.stringify(data), anySignal(signal, timeout));
  } catch (err) {
    throw transportError(err, signal, timeout, timeoutMs, "login");
  }
  const { body, tooLarge, error: readErr } = await readLimited(resp, MAX_RESPONSE_BYTES);
  if (resp.status < 200 || resp.status > 299) {
    if (signal?.aborted) throw signal.reason;
    // the status decides whether to retry, even if the body was cut off
    throw new LoginError(resp.status, errorMessage(body), resp.statusText);
  }
  if (readErr !== undefined) throw transportError(readErr, signal, timeout, timeoutMs, "read login response");
  if (tooLarge) throw new Error("aws-auth-jwt: login response too large");

  let secret: unknown;
  try {
    secret = JSON.parse(new TextDecoder().decode(body));
  } catch (err) {
    throw new Error(`aws-auth-jwt: decode login response: ${message(err)}`, { cause: err });
  }
  const token = (secret as { auth?: { client_token?: unknown } } | null)?.auth?.client_token;
  if (typeof token !== "string" || token === "") {
    throw new Error("aws-auth-jwt: login response contains no token");
  }
  return new Token(token, parseExpiry(token));
}

/** Reads the service account token; on every login, as the kubelet replaces it before it expires. */
async function readKubernetesToken(file: string): Promise<string> {
  let raw: string;
  try {
    raw = await readFile(file, "utf8");
  } catch (err) {
    throw new CredentialsError(`read Kubernetes service account token: ${message(err)}`, {
      cause: err,
      kubernetes: true,
    });
  }
  const token = raw.trim();
  if (token === "") {
    throw new CredentialsError(`Kubernetes service account token file ${file} is empty`, { kubernetes: true });
  }
  return token;
}

async function resolveCredentials(
  provider: () => Promise<AwsCredentialIdentityProvider>,
): Promise<AwsCredentialIdentity> {
  const p = await provider();
  let creds: AwsCredentialIdentity;
  try {
    creds = await p();
  } catch (err) {
    throw new CredentialsError(message(err), { cause: err });
  }
  if (!creds?.accessKeyId || !creds.secretAccessKey) {
    throw new CredentialsError("the provider returned no credentials");
  }
  return creds;
}

/** Appends the login path to addr, keeping a path prefix such as a reverse proxy's. */
export function loginURL(addr: string, path: string = LOGIN_PATH): string {
  let u: URL;
  try {
    u = new URL(addr);
  } catch {
    throw new Error(`aws-auth-jwt: invalid server address ${JSON.stringify(addr)}: want http(s)://host`);
  }
  if ((u.protocol !== "http:" && u.protocol !== "https:") || u.host === "") {
    throw new Error(`aws-auth-jwt: invalid server address ${JSON.stringify(addr)}: want http(s)://host`);
  }
  u.pathname = u.pathname.replace(/\/+$/, "") + path;
  u.search = "";
  u.hash = "";
  return u.toString();
}

function validateClaims(claims: Record<string, string> | undefined): void {
  for (const k of Object.keys(claims ?? {})) {
    if (k === "") throw new Error("aws-auth-jwt: empty claim name");
    if (k === "audience" || k === "role" || k === "jwt" || k.startsWith("iam_")) {
      throw new Error(`aws-auth-jwt: claim name ${JSON.stringify(k)} is reserved`);
    }
  }
}

/** The response body, trimmed and truncated to 512 UTF-8 bytes plus "…". */
export function errorMessage(body: Uint8Array): string {
  const msg = new TextDecoder().decode(body).trim();
  const bytes = new TextEncoder().encode(msg);
  if (bytes.length <= MAX_ERROR_MESSAGE) return msg;
  // drop a partial multi-byte character at the cut
  let end = MAX_ERROR_MESSAGE;
  while (end > 0 && (bytes[end]! & 0xc0) === 0x80) end--;
  return new TextDecoder().decode(bytes.subarray(0, end)) + "…";
}

/** Like net/http's limit: at most 10 requests per login. */
const MAX_REQUESTS = 10;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * PUTs the login request, following redirects itself (fetch's own following can't be
 * checked): 307/308 resend the request, 301/302/303 continue with a GET without body,
 * like net/http. A redirect from https to anything else is refused: for 307/308 the
 * signed, replayable login request would be sent in plain text.
 */
async function fetchFollowingRedirects(
  fetchFn: Fetch,
  endpoint: string,
  body: string,
  signal: AbortSignal | undefined,
): Promise<Response> {
  let url = new URL(endpoint);
  let method = "PUT";
  let reqBody: string | undefined = body;
  const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json" };
  for (let requests = 1; ; requests++) {
    const resp = await fetchFn(url.toString(), { method, headers, body: reqBody, signal, redirect: "manual" });
    if (resp.type === "opaqueredirect") {
      throw new Error(
        "got an opaque redirect response: this fetch hides redirects (as browsers do), so they can't be checked and followed",
      );
    }
    const location = resp.headers.get("location");
    if (!REDIRECT_STATUSES.has(resp.status) || location === null) return resp;
    await resp.body?.cancel().catch(() => {});
    if (requests >= MAX_REQUESTS) throw new Error(`stopped after ${MAX_REQUESTS} redirects`);

    const next = new URL(location, url);
    if (url.protocol === "https:" && next.protocol !== "https:") {
      throw new Error(`refusing to follow redirect from https to ${next.protocol.replace(/:$/, "")}`);
    }
    if (resp.status !== 307 && resp.status !== 308) {
      method = "GET";
      reqBody = undefined;
      delete headers["Content-Type"];
    }
    url = next;
  }
}

/** The error for a failed request or response read. */
function transportError(
  err: unknown,
  signal: AbortSignal | undefined,
  timeout: AbortSignal | undefined,
  timeoutMs: number,
  what: string,
): unknown {
  if (signal?.aborted) return signal.reason;
  if (timeout?.aborted) return new Error(`aws-auth-jwt: ${what}: timed out after ${timeoutMs}ms`, { cause: err });
  return new Error(`aws-auth-jwt: ${what}: ${message(err)}`, { cause: err });
}

/**
 * Reads at most max+1 bytes of the body; reports whether it was larger than max. A read
 * error is returned along with what was read until then.
 */
async function readLimited(
  resp: Response,
  max: number,
): Promise<{ body: Uint8Array; tooLarge: boolean; error: unknown }> {
  const chunks: Uint8Array[] = [];
  let size = 0;
  let error: unknown;
  if (resp.body) {
    const reader = resp.body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        chunks.push(value);
        size += value.length;
        if (size > max) {
          await reader.cancel().catch(() => {});
          break;
        }
      }
    } catch (err) {
      error = err ?? new Error("reading the response failed");
      await reader.cancel().catch(() => {});
    } finally {
      reader.releaseLock();
    }
  }
  const out = new Uint8Array(Math.min(size, max + 1));
  let off = 0;
  for (const c of chunks) {
    const n = Math.min(c.length, out.length - off);
    out.set(c.subarray(0, n), off);
    off += n;
    if (off === out.length) break;
  }
  return { body: out, tooLarge: size > max, error };
}

/** Combines signals (AbortSignal.any needs Node 20.3). */
function anySignal(...signals: (AbortSignal | undefined)[]): AbortSignal | undefined {
  const list = signals.filter((s): s is AbortSignal => s !== undefined);
  if (list.length <= 1) return list[0];
  if (typeof AbortSignal.any === "function") return AbortSignal.any(list);
  const ctrl = new AbortController();
  for (const s of list) {
    if (s.aborted) {
      ctrl.abort(s.reason);
      break;
    }
    s.addEventListener("abort", () => ctrl.abort(s.reason), { once: true, signal: ctrl.signal });
  }
  return ctrl.signal;
}

function message(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
