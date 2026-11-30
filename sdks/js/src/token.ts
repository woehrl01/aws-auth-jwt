/** A JWT issued by the server. */
export class Token {
  /**
   * @param value The raw JWT, to be sent as bearer token.
   * @param expiry The token's `exp` claim, or `null` if it has none. It is read without
   *   verifying the signature and only meant for deciding when to get a new token.
   */
  constructor(
    readonly value: string,
    readonly expiry: Date | null,
  ) {}

  /** Whether the token is not empty and not expired. A token without expiry is valid. */
  valid(now: number = Date.now()): boolean {
    return this.value !== "" && (this.expiry === null || now < this.expiry.getTime());
  }
}

const BASE64URL = /^[A-Za-z0-9_-]*$/;

/**
 * Returns the `exp` claim of a JWT, or `null` if it has none or the token is malformed.
 * The signature is not verified.
 */
export function parseExpiry(jwt: string): Date | null {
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
  const exp = (claims as { exp?: unknown }).exp;
  if (typeof exp !== "number" || !Number.isFinite(exp) || exp <= 0) return null;
  const date = new Date(exp * 1000);
  return Number.isNaN(date.getTime()) ? null : date;
}
