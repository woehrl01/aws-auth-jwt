const REDACTED = "REDACTED";

/**
 * A JWT issued by the server. Its value is kept out of `console.log`, `util.inspect`,
 * `JSON.stringify`, string conversion and object spread; read it with {@link value}.
 */
export class Token {
  readonly #value: string;

  /**
   * @param value The raw JWT, to be sent as bearer token.
   * @param expiry The token's `exp` claim, or `null` if it has none. It is read without
   *   verifying the signature and only meant for deciding when to get a new token.
   */
  constructor(
    value: string,
    readonly expiry: Date | null,
  ) {
    this.#value = value;
  }

  /** The raw JWT, to be sent as bearer token. */
  get value(): string {
    return this.#value;
  }

  /** Whether the token is not empty and not expired. A token without expiry is valid. */
  valid(now: number = Date.now()): boolean {
    return this.#value !== "" && (this.expiry === null || now < this.expiry.getTime());
  }

  /** A redacted form for `JSON.stringify`, without the value. */
  toJSON(): { value: string; expiry: string | null } {
    return { value: REDACTED, expiry: this.expiry?.toISOString() ?? null };
  }

  /** A redacted description for logs, without the value. */
  toString(): string {
    return `Token { value: ${REDACTED}, expiry: ${this.expiry?.toISOString() ?? "none"} }`;
  }

  /** The redacted description for `console.log` / `util.inspect` (Node.js, Bun, Deno). */
  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return this.toString();
  }
}

const BASE64URL = /^[A-Za-z0-9_-]*$/;

/**
 * Returns the `exp` claim of a JWT, or `null` if it has none or the token is malformed.
 * The signature is not verified.
 */
export function parseExpiry(jwt: string): Date | null {
  return parseNumericDate(jwt, "exp");
}

/**
 * Returns the `iat` claim of a JWT, parsed like `exp` by {@link parseExpiry}, or `null`.
 * The signature is not verified.
 */
export function parseIssuedAt(jwt: string): Date | null {
  return parseNumericDate(jwt, "iat");
}

/** Returns a NumericDate claim of a JWT, or `null` if it is missing, malformed or out of range. */
function parseNumericDate(jwt: string, claim: "exp" | "iat"): Date | null {
  const parts = jwt.split(".");
  if (parts.length !== 3) return null;
  const payload = parts[1]!.replace(/=+$/, "");
  if (!BASE64URL.test(payload) || payload.length % 4 === 1) return null;
  let claims: unknown;
  try {
    const b64 = payload.replace(/-/g, "+").replace(/_/g, "/");
    const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    claims = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return null;
  }
  if (typeof claims !== "object" || claims === null) return null;
  const value = (claims as Record<string, unknown>)[claim];
  // 253402300799 is 9999-12-31T23:59:59Z, the latest exp accepted by the SDKs of all languages
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0 || value > 253402300799) return null;
  const date = new Date(value * 1000);
  return Number.isNaN(date.getTime()) ? null : date;
}
