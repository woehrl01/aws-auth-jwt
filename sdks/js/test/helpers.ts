import { afterEach } from "bun:test";
import type { AwsCredentialIdentity } from "@smithy/types";

export const testSecretKey = "test-secret-key-do-not-leak";
export const testSessionToken = "test-session-token-do-not-leak";

export const testCreds: AwsCredentialIdentity = {
  accessKeyId: "AKIDTEST",
  secretAccessKey: testSecretKey,
  sessionToken: testSessionToken,
};

function b64url(s: string): string {
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/**
 * An unsigned JWT with the given exp in ms (omitted if null), iat in ms (omitted if not
 * given) and a marker claim, so tokens of consecutive logins differ.
 */
export function fakeJWT(expMs: number | null, n: number, iatMs?: number): string {
  const claims: Record<string, unknown> = { n };
  if (expMs !== null) claims.exp = Math.floor(expMs / 1000);
  if (iatMs !== undefined) claims.iat = Math.floor(iatMs / 1000);
  return "eyJhbGciOiJub25lIn0." + b64url(JSON.stringify(claims)) + ".c2ln";
}

export function jwtWithPayload(payload: string): string {
  return "eyJhbGciOiJub25lIn0." + b64url(payload) + ".c2ln";
}

export type Handler = (req: Request, n: number) => Response | Promise<Response>;

/** A login endpoint that counts requests. */
export class FakeServer {
  logins = 0;
  requests: Record<string, unknown>[] = [];
  paths: string[] = [];
  methods: string[] = [];
  headers: Headers[] = [];
  handler: Handler;
  readonly server: ReturnType<typeof Bun.serve>;

  constructor(handler: Handler) {
    this.handler = handler;
    this.server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch: async (req) => {
        const n = ++this.logins;
        this.paths.push(new URL(req.url).pathname);
        this.methods.push(req.method);
        this.headers.push(req.headers);
        this.requests.push(await req.json().catch(() => ({})));
        return this.handler(req, n);
      },
    });
    servers.push(this);
  }

  get url(): string {
    return `http://127.0.0.1:${this.server.port}`;
  }

  lastRequest(): Record<string, unknown> {
    return this.requests[this.requests.length - 1]!;
  }

  close(): void {
    this.server.stop(true);
  }
}

const servers: FakeServer[] = [];
afterEach(() => {
  for (const s of servers.splice(0)) s.close();
});

export function tokenResponse(token: string): Response {
  return Response.json({ auth: { client_token: token } });
}

/** Issues tokens living for lifetimeMs from now(), or without exp if lifetimeMs is 0. */
export function issue(now: () => number, lifetimeMs: number): Handler {
  return (_req, n) => tokenResponse(fakeJWT(lifetimeMs !== 0 ? now() + lifetimeMs : null, n));
}

/**
 * Issues tokens like a server whose clock is skewMs ahead of now(): iat is the server's
 * time, exp lifetimeMs after it.
 */
export function issueSkewed(now: () => number, skewMs: number, lifetimeMs: number): Handler {
  return (_req, n) => tokenResponse(fakeJWT(now() + skewMs + lifetimeMs, n, now() + skewMs));
}

export function fail(status: number, body: string): Handler {
  return () => new Response(body, { status });
}

/** A manually advanced clock, starting at 2026-01-02T03:04:05Z. */
export class Clock {
  t = Date.UTC(2026, 0, 2, 3, 4, 5);
  now = (): number => this.t;
  advance(ms: number): void {
    this.t += ms;
  }
}

export function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}

export async function until(cond: () => boolean): Promise<void> {
  while (!cond()) await new Promise((r) => setTimeout(r, 1));
}

export function decode(b64: string): string {
  return new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));
}

/** Runs fn with the given environment variables set (undefined: unset), then restores them. */
export async function withEnv<T>(vars: Record<string, string | undefined>, fn: () => Promise<T>): Promise<T> {
  const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
  const apply = (env: Record<string, string | undefined>) => {
    for (const [k, v] of Object.entries(env)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  };
  apply(vars);
  try {
    return await fn();
  } finally {
    apply(saved);
  }
}
