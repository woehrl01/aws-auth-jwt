import { describe, expect, test } from "bun:test";
import { CredentialsError, DEFAULT_AUDIENCE, login, LoginError } from "../src/index.js";
import { errorMessage } from "../src/login.js";
import {
  decode,
  fail,
  FakeServer,
  fakeJWT,
  issue,
  testCreds,
  testSecretKey,
  testSessionToken,
  tokenResponse,
} from "./helpers.js";

const LOGIN_PATH = "/v1/auth/aws/login";
const opts = { credentials: testCreds };

describe("login", () => {
  test("sends the login request", async () => {
    const exp = Math.floor((Date.now() + 3600_000) / 1000) * 1000;
    const srv = new FakeServer((_req, n) => tokenResponse(fakeJWT(exp, n)));

    const tok = await login(srv.url, { ...opts, audience: "aud1", claims: { team: "x" } });

    expect(srv.methods[0]).toBe("PUT");
    expect(srv.paths[0]).toBe(LOGIN_PATH);
    expect(srv.headers[0]!.get("content-type")).toBe("application/json");
    expect(srv.headers[0]!.get("accept")).toBe("application/json");
    const body = srv.lastRequest();
    expect(body.audience).toBe("aud1");
    expect(body.role).toBe("aud1");
    expect(body.team).toBe("x");
    expect(body.iam_http_request_method).toBe("POST");
    expect(decode(body.iam_request_url as string)).toBe("https://sts.amazonaws.com/");
    expect(decode(body.iam_request_body as string)).toBe("Action=GetCallerIdentity&Version=2011-06-15");
    const headers = JSON.parse(decode(body.iam_request_headers as string));
    expect(headers.Authorization[0]).toStartWith("AWS4-HMAC-SHA256 Credential=AKIDTEST/");
    expect(headers["X-Amz-Security-Token"]).toEqual([testSessionToken]);
    expect(Object.keys(body).sort()).toEqual([
      "audience",
      "iam_http_request_method",
      "iam_request_body",
      "iam_request_headers",
      "iam_request_url",
      "role",
      "team",
    ]);

    expect(tok.value).toBe(fakeJWT(exp, 1));
    expect(tok.expiry?.getTime()).toBe(exp);
    expect(tok.valid()).toBe(true);
  });

  test("uses the default audience", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    await login(srv.url, opts);
    expect(srv.lastRequest().audience).toBe(DEFAULT_AUDIENCE);
    expect(srv.lastRequest().role).toBe(DEFAULT_AUDIENCE);
    expect(DEFAULT_AUDIENCE).toBe("generic");
  });

  test("sends the IAM server ID", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    await login(srv.url, { ...opts, iamServerId: "auth.example.com" });
    const headers = JSON.parse(decode(srv.lastRequest().iam_request_headers as string));
    expect(headers["X-Vault-AWS-IAM-Server-ID"]).toEqual(["auth.example.com"]);
  });

  test("rejects reserved claims before any I/O", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    for (const name of ["role", "audience", "iam_request_url", ""]) {
      await expect(login(srv.url, { ...opts, claims: { [name]: "x" } })).rejects.toThrow(/aws-auth-jwt: /);
    }
    expect(srv.logins).toBe(0);
  });

  const errorCases: [number, string, boolean, string][] = [
    [400, "bad", false, "aws-auth-jwt: login failed: 400 Bad Request: bad"],
    [401, "", false, "aws-auth-jwt: login failed: 401 Unauthorized"],
    [429, "slow down", true, "aws-auth-jwt: login failed: 429 Too Many Requests: slow down"],
    [503, "no signing key available\n", true, "aws-auth-jwt: login failed: 503 Service Unavailable: no signing key available"],
  ];
  for (const [status, body, temporary, message] of errorCases) {
    test(`maps ${status} to a LoginError`, async () => {
      const srv = new FakeServer(fail(status, body));
      const err = await login(srv.url, opts).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(LoginError);
      const le = err as LoginError;
      expect(le.statusCode).toBe(status);
      expect(le.body).toBe(body.trim());
      expect(le.temporary).toBe(temporary);
      expect(le.message).toBe(message);
      expect(le.name).toBe("LoginError");
    });
  }

  test("truncates long error bodies", async () => {
    const srv = new FakeServer(fail(500, "x".repeat(2000)));
    const err = (await login(srv.url, opts).catch((e: unknown) => e)) as LoginError;
    expect(err.body).toBe("x".repeat(512) + "…");
  });

  test("truncates at a character boundary", () => {
    const body = new TextEncoder().encode("a" + "ä".repeat(600));
    const msg = errorMessage(body);
    expect(msg).toBe("a" + "ä".repeat(255) + "…"); // 1 + 255*2 = 511 bytes
    expect(errorMessage(new TextEncoder().encode("  short \n"))).toBe("short");
  });

  const badResponses: [string, number, string][] = [
    ["not json", 200, "<html>proxy error</html>"],
    ["empty token", 200, '{"auth":{"client_token":""}}'],
    ["no auth", 200, "{}"],
    ["null", 200, "null"],
    ["token not a string", 200, '{"auth":{"client_token":42}}'],
    ["too large", 200, '{"auth":{"client_token":"' + "a".repeat(1 << 20) + '"}}'],
  ];
  for (const [name, status, body] of badResponses) {
    test(`rejects a bad response: ${name}`, async () => {
      const srv = new FakeServer(fail(status, body));
      await expect(login(srv.url, opts)).rejects.toThrow(/^aws-auth-jwt: /);
    });
  }

  test("reports a too large response", async () => {
    const srv = new FakeServer(fail(200, "a".repeat((1 << 20) + 10)));
    await expect(login(srv.url, opts)).rejects.toThrow("aws-auth-jwt: login response too large");
  });

  test("accepts a response of exactly 1 MiB", async () => {
    const prefix = '{"auth":{"client_token":"';
    const suffix = '"}}';
    const body = prefix + "a".repeat((1 << 20) - prefix.length - suffix.length) + suffix;
    const srv = new FakeServer(fail(200, body));
    expect((await login(srv.url, opts)).value.length).toBe((1 << 20) - prefix.length - suffix.length);
  });

  test("joins the login path", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    const cases: [string, string][] = [
      [srv.url, LOGIN_PATH],
      [srv.url + "/", LOGIN_PATH],
      [srv.url + "/prefix", "/prefix" + LOGIN_PATH],
      [srv.url + "/prefix/?x=1#frag", "/prefix" + LOGIN_PATH],
    ];
    for (const [addr, want] of cases) {
      await login(addr, opts);
      expect(srv.paths[srv.paths.length - 1]).toBe(want);
    }
    for (const addr of ["", "auth.example.com", "ftp://auth.example.com", "https://"]) {
      await expect(login(addr, opts)).rejects.toThrow(/aws-auth-jwt: invalid server address/);
    }
    expect(srv.logins).toBe(cases.length);
  });

  test("does not leak credentials in errors", async () => {
    const srv = new FakeServer(fail(500, "upstream failed"));
    const check = (err: unknown) => {
      expect(err).toBeInstanceOf(Error);
      const text = `${(err as Error).message} ${String((err as Error).cause)}`;
      expect(text).not.toContain(testSecretKey);
      expect(text).not.toContain(testSessionToken);
    };
    check(await login(srv.url, opts).catch((e: unknown) => e));

    // a transport error must not leak them either
    const url = srv.url;
    srv.close();
    const err = await login(url, opts).catch((e: unknown) => e);
    expect((err as Error).message).toStartWith("aws-auth-jwt: login: ");
    check(err);
  });

  test("wraps credential failures in a CredentialsError", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    const cause = new Error("no identity");
    const err = await login(srv.url, {
      credentials: async () => {
        throw cause;
      },
    }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CredentialsError);
    expect((err as Error).message).toBe("aws-auth-jwt: no usable AWS credentials: no identity");
    expect((err as Error).cause).toBe(cause);

    const empty = await login(srv.url, { credentials: { accessKeyId: "", secretAccessKey: "" } }).catch(
      (e: unknown) => e,
    );
    expect(empty).toBeInstanceOf(CredentialsError);
    expect(srv.logins).toBe(0);
  });

  test("calls a credential provider", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    let calls = 0;
    await login(srv.url, {
      credentials: async () => {
        calls++;
        return { accessKeyId: "AKIDPROVIDER", secretAccessKey: "s" };
      },
    });
    expect(calls).toBe(1);
    const headers = JSON.parse(decode(srv.lastRequest().iam_request_headers as string));
    expect(headers.Authorization[0]).toContain("Credential=AKIDPROVIDER/");
  });

  test("uses the default credential chain", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    const vars: Record<string, string | undefined> = {
      AWS_ACCESS_KEY_ID: "AKIDFROMENV",
      AWS_SECRET_ACCESS_KEY: "secret-from-env",
      AWS_SESSION_TOKEN: "token-from-env",
      // never pick up the developer's own profile
      AWS_PROFILE: undefined,
      AWS_DEFAULT_PROFILE: undefined,
      AWS_CREDENTIAL_EXPIRATION: undefined,
    };
    const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
    const apply = (env: Record<string, string | undefined>) => {
      for (const [k, v] of Object.entries(env)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    };
    apply(vars);
    try {
      await login(srv.url);
    } finally {
      apply(saved);
    }
    const headers = JSON.parse(decode(srv.lastRequest().iam_request_headers as string));
    expect(headers.Authorization[0]).toContain("Credential=AKIDFROMENV/");
    expect(headers["X-Amz-Security-Token"]).toEqual(["token-from-env"]);
  });

  test("uses a custom fetch", async () => {
    let seen: Request | undefined;
    const tok = await login("https://auth.example.com/base/", {
      ...opts,
      fetch: async (input, init) => {
        seen = new Request(input, init);
        return tokenResponse("a.b.c");
      },
    });
    expect(seen?.url).toBe("https://auth.example.com/base/v1/auth/aws/login");
    expect(seen?.method).toBe("PUT");
    expect(tok.value).toBe("a.b.c");
    expect(tok.expiry).toBeNull();
  });

  test("times out", async () => {
    const srv = new FakeServer(() => new Promise<Response>(() => {}));
    const start = Date.now();
    await expect(login(srv.url, { ...opts, timeoutMs: 50 })).rejects.toThrow(
      "aws-auth-jwt: login: timed out after 50ms",
    );
    expect(Date.now() - start).toBeLessThan(2000);
  });

  test("rejects with the abort reason", async () => {
    const srv = new FakeServer(() => new Promise<Response>(() => {}));
    const ctrl = new AbortController();
    const reason = new Error("caller gave up");
    setTimeout(() => ctrl.abort(reason), 20);
    expect(await login(srv.url, { ...opts, signal: ctrl.signal }).catch((e: unknown) => e)).toBe(reason);

    // already aborted: no request
    expect(await login(srv.url, { ...opts, signal: ctrl.signal }).catch((e: unknown) => e)).toBe(reason);
    expect(srv.logins).toBe(1);
  });

  test("an abort interrupts a stalled credential provider", async () => {
    const srv = new FakeServer(() => tokenResponse(fakeJWT(null, 1)));
    const ctrl = new AbortController();
    const reason = new Error("caller gave up");
    setTimeout(() => ctrl.abort(reason), 20);
    const start = Date.now();
    const err = await login(srv.url, {
      credentials: () => new Promise(() => {}),
      signal: ctrl.signal,
    }).catch((e: unknown) => e);
    expect(err).toBe(reason);
    expect(err).not.toBeInstanceOf(CredentialsError);
    expect(Date.now() - start).toBeLessThan(2000);
    expect(srv.logins).toBe(0);
  });
});
