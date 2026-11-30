import { describe, expect, test } from "bun:test";
import { LoginError, type Token, TokenSource, type TokenSourceOptions } from "../src/index.js";
import { Clock, deferred, fail, FakeServer, issue, issueSkewed, testCreds, until } from "./helpers.js";

const MIN = 60_000;
const SEC = 1_000;

function source(srv: FakeServer, clock: Clock, extra: TokenSourceOptions = {}): TokenSource {
  return new TokenSource(srv.url, { credentials: testCreds, now: clock.now, ...extra });
}

describe("TokenSource", () => {
  test("caches the token", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 60 * MIN));
    const ts = source(srv, c);

    const first = await ts.token();
    c.advance(30 * MIN);
    expect(await ts.token()).toBe(first);
    expect(srv.logins).toBe(1);
  });

  test("refreshes a minute early", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 10 * MIN));
    const ts = source(srv, c);

    const first = await ts.token();
    c.advance(8 * MIN + 59 * SEC);
    await ts.token();
    expect(srv.logins).toBe(1);

    c.advance(2 * SEC); // 9m01s: less than 1m left
    expect(await ts.token()).not.toBe(first);
    expect(srv.logins).toBe(2);
  });

  test("refreshes short-lived tokens at 80% of their lifetime", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, MIN));
    const ts = source(srv, c);

    await ts.token();
    c.advance(47 * SEC);
    await ts.token();
    expect(srv.logins).toBe(1);

    c.advance(2 * SEC); // 49s: less than 20% (12s) left
    await ts.token();
    expect(srv.logins).toBe(2);
  });

  test("honours refreshBeforeMs, capped at half the lifetime", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 60 * MIN));
    let ts = source(srv, c, { refreshBeforeMs: 10 * MIN });

    await ts.token();
    c.advance(49 * MIN);
    await ts.token();
    expect(srv.logins).toBe(1);
    c.advance(2 * MIN);
    await ts.token();
    expect(srv.logins).toBe(2);

    // a margin longer than the lifetime is capped at half of it
    ts = source(srv, c, { refreshBeforeMs: 120 * MIN });
    await ts.token();
    await ts.token();
    expect(srv.logins).toBe(3);
    c.advance(29 * MIN);
    await ts.token();
    expect(srv.logins).toBe(3);
    c.advance(2 * MIN);
    await ts.token();
    expect(srv.logins).toBe(4);
  });

  test("uses a token without exp for 5 minutes", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 0));
    const ts = source(srv, c);

    const first = await ts.token();
    expect(first.expiry).toBeNull();
    c.advance(4 * MIN + 59 * SEC);
    await ts.token();
    expect(srv.logins).toBe(1);

    c.advance(2 * SEC);
    await ts.token();
    expect(srv.logins).toBe(2);
  });

  test("falls back to the cached token when a refresh fails", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 10 * MIN));
    const ts = source(srv, c);

    const first = await ts.token();
    srv.handler = fail(503, "down");
    c.advance(9 * MIN + 30 * SEC); // in the refresh window

    expect(await ts.token()).toBe(first);
    expect(srv.logins).toBe(2);

    c.advance(4 * SEC); // within 5s of the failed attempt
    await ts.token();
    expect(srv.logins).toBe(2);

    c.advance(SEC); // 5s after it
    await ts.token();
    expect(srv.logins).toBe(3);

    c.advance(30 * SEC); // the cached token has expired
    const err = await ts.token().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(LoginError);
    expect((err as LoginError).statusCode).toBe(503);
  });

  test("returns the same error for a second without a token", async () => {
    const c = new Clock();
    const srv = new FakeServer(fail(503, "down"));
    const ts = source(srv, c);

    const err1 = await ts.token().catch((e: unknown) => e);
    expect(err1).toBeInstanceOf(LoginError);
    c.advance(500);
    expect(await ts.token().catch((e: unknown) => e)).toBe(err1);
    expect(srv.logins).toBe(1);

    srv.handler = issue(c.now, 60 * MIN);
    c.advance(600);
    await ts.token();
    expect(srv.logins).toBe(2);
  });

  test("shares a single login between concurrent callers", async () => {
    const c = new Clock();
    const release = deferred();
    const srv = new FakeServer(async (req, n) => {
      await release.promise;
      return issue(c.now, 60 * MIN)(req, n);
    });
    const ts = source(srv, c);

    const calls = Array.from({ length: 20 }, () => ts.token());
    await until(() => srv.logins > 0);
    await new Promise((r) => setTimeout(r, 20));
    release.resolve();
    const tokens = await Promise.all(calls);

    expect(srv.logins).toBe(1);
    for (const tok of tokens) expect(tok).toBe(tokens[0]!);
  });

  test("other callers get the still valid token while a refresh hangs", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 10 * MIN));
    const ts = source(srv, c);
    const first = await ts.token();

    const release = deferred();
    srv.handler = async (req, n) => {
      await release.promise;
      return issue(c.now, 10 * MIN)(req, n);
    };
    c.advance(9 * MIN + 30 * SEC); // inside the refresh window, still valid

    const leader = ts.token();
    await until(() => srv.logins > 1);
    try {
      expect(await ts.token(AbortSignal.timeout(1000))).toBe(first);
    } finally {
      release.resolve();
    }
    expect(await leader).not.toBe(first);
    expect(srv.logins).toBe(2);
  });

  test("a waiter can give up without affecting the login", async () => {
    const c = new Clock();
    const release = deferred();
    const srv = new FakeServer(async (req, n) => {
      await release.promise;
      return issue(c.now, 60 * MIN)(req, n);
    });
    const ts = source(srv, c);

    const leader = ts.token(); // blocked in the server
    await until(() => srv.logins > 0);

    const start = Date.now();
    const waiter = ts.token(AbortSignal.timeout(50)).catch((e: unknown) => e);
    expect(((await waiter) as Error).name).toBe("TimeoutError");
    expect(Date.now() - start).toBeLessThan(1000);

    release.resolve();
    const tok = await leader;
    expect(await ts.token()).toBe(tok);
    expect(srv.logins).toBe(1);
  });

  test("an aborted leader is not cached", async () => {
    const c = new Clock();
    const srv = new FakeServer((req, n) => {
      if (n === 1) return new Promise<Response>(() => {}); // the first login hangs
      return issue(c.now, 60 * MIN)(req, n);
    });
    const ts = source(srv, c);

    const ctrl = new AbortController();
    const reason = new Error("leader cancelled");
    const leader = ts.token(ctrl.signal).catch((e: unknown) => e);
    await until(() => srv.logins > 0);

    const waiter = ts.token();
    await new Promise((r) => setTimeout(r, 20));
    ctrl.abort(reason);

    expect(await leader).toBe(reason);
    // the abort is not cached: the waiter logs in itself
    const tok: Token = await waiter;
    expect(tok.valid(c.now())).toBe(true);
    expect(srv.logins).toBe(2);
  });

  test("an aborted leader stalled on credentials is not cached", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 60 * MIN));
    let calls = 0;
    const ts = source(srv, c, {
      credentials: () => (++calls === 1 ? new Promise(() => {}) : Promise.resolve(testCreds)),
    });

    const ctrl = new AbortController();
    const reason = new Error("leader cancelled");
    const leader = ts.token(ctrl.signal).catch((e: unknown) => e);
    await until(() => calls > 0);

    const waiter = ts.token();
    await new Promise((r) => setTimeout(r, 20));
    ctrl.abort(reason);

    expect(await leader).toBe(reason);
    // the in-flight slot is released: the waiter logs in itself
    const tok: Token = await waiter;
    expect(tok.valid(c.now())).toBe(true);
    expect(calls).toBe(2);
    expect(srv.logins).toBe(1);
    // the abort is not cached either
    expect(await ts.token()).toBe(tok);
  });

  test("an already aborted signal does not log in", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 60 * MIN));
    const ts = source(srv, c);
    const reason = new Error("nope");
    expect(await ts.token(AbortSignal.abort(reason)).catch((e: unknown) => e)).toBe(reason);
    expect(srv.logins).toBe(0);
    await ts.token();
    expect(srv.logins).toBe(1);
  });

  test("rejects an already expired token", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, -MIN));
    const ts = source(srv, c);

    await expect(ts.token()).rejects.toThrow("aws-auth-jwt: server issued an already expired token");
    await expect(ts.token()).rejects.toThrow("aws-auth-jwt: server issued an already expired token");
    expect(srv.logins).toBe(1);

    c.advance(1100);
    await ts.token().catch(() => {});
    expect(srv.logins).toBe(2);
  });

  test("a client clock behind the server's refreshes before the server-side expiry", async () => {
    const c = new Clock();
    // the server is 10 minutes ahead: exp is 20 minutes away on the client's clock,
    // but the token expires 10 minutes from now
    const srv = new FakeServer(issueSkewed(c.now, 10 * MIN, 10 * MIN));
    const ts = source(srv, c);

    const first = await ts.token();
    expect(first.expiry?.getTime()).toBe(c.t + 20 * MIN); // Token.expiry stays exp
    c.advance(8 * MIN + 59 * SEC);
    expect(await ts.token()).toBe(first);
    expect(srv.logins).toBe(1);

    c.advance(2 * SEC); // 9m01s: less than 1m left on the server's clock
    expect(await ts.token()).not.toBe(first);
    expect(srv.logins).toBe(2);
  });

  test("the margin is computed from the skew-corrected lifetime", async () => {
    const c = new Clock();
    // 1 minute left on the server's clock: refresh at 80% of it (48s), not of 11 minutes
    const srv = new FakeServer(issueSkewed(c.now, 10 * MIN, MIN));
    const ts = source(srv, c);

    await ts.token();
    c.advance(47 * SEC);
    await ts.token();
    expect(srv.logins).toBe(1);
    c.advance(2 * SEC);
    await ts.token();
    expect(srv.logins).toBe(2);
  });

  test("a token already expired on the server's clock is rejected", async () => {
    const c = new Clock();
    // exp is 5 minutes away locally, but the server is 10 minutes ahead
    const srv = new FakeServer(issueSkewed(c.now, 10 * MIN, -5 * MIN));
    const ts = source(srv, c);
    await expect(ts.token()).rejects.toThrow("aws-auth-jwt: server issued an already expired token");
  });

  test("equal clocks or a client clock ahead change nothing", async () => {
    for (const skew of [0, -10 * MIN]) {
      const c = new Clock();
      const srv = new FakeServer(issueSkewed(c.now, skew, 60 * MIN));
      const ts = source(srv, c);
      const lifetime = 60 * MIN + skew; // on the client's clock

      const first = await ts.token();
      expect(first.expiry?.getTime()).toBe(c.t + lifetime);
      c.advance(lifetime - MIN - SEC);
      expect(await ts.token()).toBe(first);
      expect(srv.logins).toBe(1);
      c.advance(2 * SEC);
      expect(await ts.token()).not.toBe(first);
      expect(srv.logins).toBe(2);
    }
  });

  test("resolves the credential provider once and calls it on every login", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 10 * MIN));
    let calls = 0;
    const ts = new TokenSource(srv.url, {
      now: c.now,
      credentials: async () => {
        calls++;
        return testCreds;
      },
    });
    await ts.token();
    c.advance(10 * MIN);
    await ts.token();
    expect(calls).toBe(2);
    expect(srv.logins).toBe(2);
  });

  test("copies the claims", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 10 * MIN));
    const claims: Record<string, string> = { team: "a" };
    const ts = source(srv, c, { claims });
    claims.team = "b";
    await ts.token();
    expect(srv.lastRequest().team).toBe("a");
  });

  test("authHeader", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 10 * MIN));
    const ts = source(srv, c);
    expect(await ts.authHeader()).toBe(`Bearer ${(await ts.token()).value}`);
  });
});

describe("TokenSource.fetch", () => {
  test("sets the Authorization header", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 60 * MIN));
    const ts = source(srv, c);

    let gotAuth = null as string | null;
    let gotOriginal = null as string | null;
    const api = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        gotAuth = req.headers.get("authorization");
        gotOriginal = req.headers.get("x-original");
        return new Response("ok");
      },
    });
    try {
      const headers = new Headers({ "X-Original": "1" });
      const resp = await ts.fetch(`http://127.0.0.1:${api.port}/`, { headers });
      expect(await resp.text()).toBe("ok");
      expect(gotAuth).toBe(`Bearer ${(await ts.token()).value}`);
      expect(gotOriginal).toBe("1");
      expect(headers.get("authorization")).toBeNull(); // the caller's headers are not modified

      // a Request object keeps its headers
      gotOriginal = null;
      const req = new Request(`http://127.0.0.1:${api.port}/`, { headers: { "X-Original": "2" } });
      await ts.fetch(req);
      expect(gotOriginal as string | null).toBe("2");
      expect(gotAuth).toStartWith("Bearer ey");
      expect(req.headers.get("authorization")).toBeNull();
    } finally {
      api.stop(true);
    }
  });

  test("redirects keep the token on the same origin only", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 60 * MIN));
    const ts = source(srv, c);

    let otherAuth = "unset" as string | null;
    // another port: another origin
    const other = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        otherAuth = req.headers.get("authorization");
        return new Response("other");
      },
    });
    let sameAuth = "unset" as string | null;
    const api = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        switch (new URL(req.url).pathname) {
          case "/elsewhere":
            return Response.redirect(`http://127.0.0.1:${other.port}/`, 302);
          case "/moved":
            return new Response(null, { status: 302, headers: { Location: "/target" } });
          default:
            sameAuth = req.headers.get("authorization");
            return new Response("target");
        }
      },
    });
    try {
      expect(await (await ts.fetch(`http://127.0.0.1:${api.port}/elsewhere`)).text()).toBe("other");
      expect(await (await ts.fetch(`http://127.0.0.1:${api.port}/moved`)).text()).toBe("target");
      expect(otherAuth).toBeNull();
      expect(sameAuth).toBe(`Bearer ${(await ts.token()).value}`);
    } finally {
      api.stop(true);
      other.stop(true);
    }
  });

  test("wrapFetch uses the given fetch", async () => {
    const c = new Clock();
    const srv = new FakeServer(issue(c.now, 60 * MIN));
    const ts = source(srv, c);
    const seen: Headers[] = [];
    const f = ts.wrapFetch(async (_input, init) => {
      seen.push(new Headers(init?.headers));
      return new Response("ok");
    });
    await f("http://api.invalid/", { method: "POST", body: "x", headers: [["X-A", "1"]] });
    expect(seen[0]!.get("authorization")).toStartWith("Bearer ey");
    expect(seen[0]!.get("x-a")).toBe("1");
  });

  test("rejects with the login error and does not send the request", async () => {
    const srv = new FakeServer(fail(401, ""));
    const ts = new TokenSource(srv.url, { credentials: testCreds });
    let sent = false;
    const f = ts.wrapFetch(async () => {
      sent = true;
      return new Response("ok");
    });
    const err = await f("http://api.invalid/").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(LoginError);
    expect((err as LoginError).statusCode).toBe(401);
    expect(sent).toBe(false);
  });

  test("uses the request's signal for the login", async () => {
    const srv = new FakeServer(() => new Promise<Response>(() => {}));
    const ts = new TokenSource(srv.url, { credentials: testCreds });
    const reason = new Error("request aborted");
    const ctrl = new AbortController();
    setTimeout(() => ctrl.abort(reason), 20);
    const err = await ts.fetch("http://api.invalid/", { signal: ctrl.signal }).catch((e: unknown) => e);
    expect(err).toBe(reason);
  });
});
