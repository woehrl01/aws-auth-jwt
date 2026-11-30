import type { AwsCredentialIdentityProvider } from "@smithy/types";
import { abortable } from "./abort.js";
import { credentialProvider, doLogin, type Fetch, type LoginOptions } from "./login.js";
import { parseIssuedAt, type Token } from "./token.js";

/** How long a token without exp is used. */
const NO_EXPIRY_LIFETIME_MS = 5 * 60_000;
/** Caps the default refresh margin. */
const MAX_REFRESH_BEFORE_MS = 60_000;
/** Minimum time between refresh attempts while the cached token is still valid. */
const RETRY_WHILE_VALID_MS = 5_000;
/** How long a failed login is returned as-is when there is no valid token. */
const RETRY_WITHOUT_TOKEN_MS = 1_000;

/** Options for {@link TokenSource}. */
export interface TokenSourceOptions extends LoginOptions {
  /**
   * How long before its expiry a token is replaced, in milliseconds. Default: the smaller
   * of 1 minute and 20% of the token's lifetime. Capped at half the lifetime.
   */
  refreshBeforeMs?: number;
  /** The current time in milliseconds since the epoch, for tests. Default `Date.now`. */
  now?: () => number;
}

/**
 * Returns a cached token and gets a new one shortly before it expires. Concurrent callers
 * share a single login. While the cached token is still valid, only the caller that started
 * a refresh waits for it; the others get the cached token.
 *
 * If getting a new token fails while the cached one is still valid, the cached token is
 * returned and the login is retried at most every 5 seconds. Without a valid token, the
 * error is thrown, and for one second without contacting the server again.
 */
export class TokenSource {
  readonly #addr: string;
  readonly #options: TokenSourceOptions;
  readonly #now: () => number;
  readonly #provider: () => Promise<AwsCredentialIdentityProvider>;

  #token: Token | undefined;
  #refreshAt = 0; // when to get a new token
  #expiresAt = 0; // when the cached token can no longer be used
  #nextAttempt = 0; // no login before this time
  #lastErr: unknown;
  #inflight: Promise<unknown> | undefined;

  /** No login happens until the first token is requested. */
  constructor(addr: string, options: TokenSourceOptions = {}) {
    this.#addr = addr;
    this.#options = { ...options, claims: options.claims && { ...options.claims } };
    this.#now = options.now ?? Date.now;
    // resolved once, asked on every login, so rotating credentials keep working
    this.#provider = credentialProvider(options.credentials);
  }

  /**
   * Returns a valid token, logging in if there is none or it expires soon. If `signal`
   * aborts, this call rejects with its reason; the abort is not cached for other callers.
   */
  async token(signal?: AbortSignal): Promise<Token> {
    for (;;) {
      signal?.throwIfAborted();
      const now = this.#now();
      const valid = this.#token !== undefined && now < this.#expiresAt;
      if (valid && now < this.#refreshAt) return this.#token!;
      if (now < this.#nextAttempt) {
        if (valid) return this.#token!;
        throw this.#lastErr;
      }

      if (this.#inflight) {
        // only the caller that started the refresh waits for it
        if (valid) return this.#token!;
        // the outcome is in the cache; if the login was aborted by its caller, this
        // caller starts a new one (#refresh never rejects)
        await abortable(this.#inflight, signal);
        continue;
      }

      const call = this.#refresh(signal);
      this.#inflight = call;
      const err = await call;
      if (err !== undefined && signal?.aborted) throw err;
    }
  }

  /** The value for an Authorization header: `Bearer <token>`. */
  async authHeader(signal?: AbortSignal): Promise<string> {
    return `Bearer ${(await this.token(signal)).value}`;
  }

  /**
   * Returns a `fetch` that sets `Authorization: Bearer <token>` on every request and then
   * calls `base` (default `globalThis.fetch` at call time). Logins use the request's signal.
   * The caller's headers and Request objects are not modified.
   *
   * The token goes to every host the returned `fetch` is called for, so only use it for
   * services that should receive it. On redirects, `fetch` (Node.js, Bun, Deno) drops the
   * `Authorization` header when the origin changes and keeps it on the same origin; a
   * custom `base` should do the same.
   */
  wrapFetch(base?: Fetch): Fetch {
    return async (input, init) => {
      const signal = init?.signal ?? (input instanceof Request ? input.signal : undefined);
      const auth = await this.authHeader(signal ?? undefined);
      const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      headers.set("Authorization", auth);
      return (base ?? globalThis.fetch)(input, { ...init, headers });
    };
  }

  /** A `fetch` that sets `Authorization: Bearer <token>` on every request, see {@link wrapFetch}. */
  readonly fetch: Fetch = this.wrapFetch();

  /** Logs in and stores the outcome. A failure caused by signal is not stored. Never rejects. */
  async #refresh(signal: AbortSignal | undefined): Promise<unknown> {
    let tok: Token | undefined;
    let err: unknown;
    try {
      tok = await doLogin(this.#addr, this.#options, this.#provider, this.#now, signal);
    } catch (e) {
      err = e ?? new Error("aws-auth-jwt: login failed");
    }
    this.#inflight = undefined;

    const now = this.#now();
    if (tok) {
      // the server sets iat to its own time: if the local clock is behind, the token
      // expires earlier on it than exp says. A local clock ahead only refreshes early.
      const skew = (parseIssuedAt(tok.value)?.getTime() ?? now) - now;
      const expiresAt = tok.expiry ? tok.expiry.getTime() - Math.max(skew, 0) : now + NO_EXPIRY_LIFETIME_MS;
      if (now >= expiresAt) {
        err = new Error("aws-auth-jwt: server issued an already expired token");
      } else {
        this.#token = tok;
        this.#expiresAt = expiresAt;
        this.#refreshAt = expiresAt - this.#refreshMargin(expiresAt - now, tok.expiry !== null);
        this.#nextAttempt = 0;
        this.#lastErr = undefined;
        return undefined;
      }
    }
    if (signal?.aborted) return err;

    this.#lastErr = err;
    this.#nextAttempt =
      now + (this.#token !== undefined && now < this.#expiresAt ? RETRY_WHILE_VALID_MS : RETRY_WITHOUT_TOKEN_MS);
    return err;
  }

  /**
   * How long before its expiry a token with the given remaining lifetime is replaced.
   * A token without exp is used for its whole (assumed) lifetime.
   */
  #refreshMargin(lifetime: number, hasExpiry: boolean): number {
    if (!hasExpiry) return 0;
    const before = this.#options.refreshBeforeMs ?? 0;
    const margin = before > 0 ? before : Math.min(MAX_REFRESH_BEFORE_MS, lifetime / 5);
    return Math.min(margin, lifetime / 2);
  }
}
