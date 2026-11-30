import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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
  withEnv,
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
    await withEnv(vars, () => login(srv.url));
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

  test("resends the login request on 307 and 308", async () => {
    for (const status of [307, 308]) {
      const target = new FakeServer(issue(Date.now, 3600_000));
      const front = new FakeServer((req) =>
        new URL(req.url).pathname === "/moved"
          ? Response.redirect(target.url + LOGIN_PATH, status) // another origin
          : new Response(null, { status, headers: { Location: "/moved" } }), // relative
      );
      await login(front.url, opts);
      expect(front.paths).toEqual([LOGIN_PATH, "/moved"]);
      expect(front.methods).toEqual(["PUT", "PUT"]);
      expect(target.methods).toEqual(["PUT"]);
      expect(target.headers[0]!.get("content-type")).toBe("application/json");
      expect(target.lastRequest().audience).toBe(DEFAULT_AUDIENCE);
      expect(target.lastRequest().iam_request_headers).toBe(front.requests[0]!.iam_request_headers);
    }
  });

  test("continues with a GET without body on 301, 302 and 303", async () => {
    for (const status of [301, 302, 303]) {
      let body = "unset";
      const target = new FakeServer(async (req, n) => {
        body = await req.clone().text();
        return issue(Date.now, 3600_000)(req, n);
      });
      const front = new FakeServer(() => Response.redirect(target.url + "/elsewhere", status));
      await login(front.url, opts);
      expect(target.methods).toEqual(["GET"]);
      expect(target.paths).toEqual(["/elsewhere"]);
      expect(target.headers[0]!.get("content-type")).toBeNull();
      expect(body).toBe("");
    }
  });

  test("refuses a redirect from https to http", async () => {
    const calls: [string, RequestInit | undefined][] = [];
    const fetch = async (input: string | URL | Request, init?: RequestInit) => {
      calls.push([String(input), init]);
      return new Response(null, { status: 308, headers: { Location: "http://auth.example.com" + LOGIN_PATH } });
    };
    await expect(login("https://auth.example.com", { ...opts, fetch })).rejects.toThrow(
      "aws-auth-jwt: login: refusing to follow redirect from https to http",
    );
    expect(calls.length).toBe(1); // the signed request was not sent in plain text
    expect(calls[0]![1]?.redirect).toBe("manual");
  });

  test("follows https redirects with a custom fetch", async () => {
    const urls: string[] = [];
    const tok = await login("https://auth.example.com", {
      ...opts,
      fetch: async (input) => {
        urls.push(String(input));
        return urls.length === 1
          ? new Response(null, { status: 307, headers: { Location: "https://auth2.example.com/v2" } })
          : tokenResponse("a.b.c");
      },
    });
    expect(tok.value).toBe("a.b.c");
    expect(urls).toEqual(["https://auth.example.com" + LOGIN_PATH, "https://auth2.example.com/v2"]);
  });

  test("stops after 10 redirects", async () => {
    const srv = new FakeServer(() => new Response(null, { status: 307, headers: { Location: LOGIN_PATH } }));
    await expect(login(srv.url, opts)).rejects.toThrow("aws-auth-jwt: login: stopped after 10 redirects");
    expect(srv.logins).toBe(10);
  });

  test("returns a redirect without Location as is", async () => {
    const srv = new FakeServer(() => new Response("moved", { status: 302 }));
    const err = (await login(srv.url, opts).catch((e: unknown) => e)) as LoginError;
    expect(err).toBeInstanceOf(LoginError);
    expect(err.statusCode).toBe(302);
    expect(err.body).toBe("moved");
  });

  test("rejects an opaque redirect", async () => {
    const opaque = Object.defineProperty(new Response(null), "type", { value: "opaqueredirect" });
    await expect(login("https://auth.example.com", { ...opts, fetch: async () => opaque })).rejects.toThrow(
      /^aws-auth-jwt: login: got an opaque redirect response/,
    );
  });

  test("the timeout covers redirects", async () => {
    const stalled = new FakeServer(() => new Promise<Response>(() => {}));
    const front = new FakeServer(() => Response.redirect(stalled.url + LOGIN_PATH, 307));
    await expect(login(front.url, { ...opts, timeoutMs: 50 })).rejects.toThrow(
      "aws-auth-jwt: login: timed out after 50ms",
    );
    expect(stalled.logins).toBe(1);
  });

  /** A response whose body fails after "partial". */
  const brokenBody = (status: number) => {
    let pulls = 0;
    return new Response(
      new ReadableStream({
        pull(c) {
          if (pulls++ === 0) c.enqueue(new TextEncoder().encode("partial"));
          else c.error(new Error("connection reset"));
        },
      }),
      { status },
    );
  };

  test("the status decides when the body can't be read", async () => {
    const addr = "https://auth.example.com";
    const err = (await login(addr, { ...opts, fetch: async () => brokenBody(503) }).catch(
      (e: unknown) => e,
    )) as LoginError;
    expect(err).toBeInstanceOf(LoginError);
    expect(err.statusCode).toBe(503);
    expect(err.temporary).toBe(true);
    expect(err.body).toBe("partial");

    await expect(login(addr, { ...opts, fetch: async () => brokenBody(200) })).rejects.toThrow(
      "aws-auth-jwt: read login response: connection reset",
    );
  });

  test("the default chain's STS calls fall back to us-east-1", async () => {
    // an assume role profile: the chain calls sts:AssumeRole, here on a fake STS endpoint
    const regions: string[] = [];
    const sts = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const auth = req.headers.get("authorization") ?? "";
        regions.push(/Credential=AKIDBASE\/\d{8}\/([^/]+)\/sts\//.exec(auth)?.[1] ?? auth);
        return new Response(
          `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>` +
            `<Credentials><AccessKeyId>AKIDASSUMED</AccessKeyId><SecretAccessKey>s</SecretAccessKey>` +
            `<SessionToken>t</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>` +
            `<AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/r/s</Arn>` +
            `<AssumedRoleId>AROA:s</AssumedRoleId></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>`,
          { headers: { "Content-Type": "text/xml" } },
        );
      },
    });
    const srv = new FakeServer(issue(Date.now, 3600_000));
    // [want, AWS_REGION, profile region]
    const cases: [string, string | undefined, string | undefined][] = [
      ["us-east-1", undefined, undefined],
      ["eu-central-1", "eu-central-1", undefined],
      ["eu-west-1", undefined, "eu-west-1"],
    ];
    try {
      for (const [want, envRegion, profileRegion] of cases) {
        // a fresh directory per case: the AWS SDK caches parsed files by path
        const dir = mkdtempSync(join(tmpdir(), "aws-auth-jwt-"));
        try {
          writeFileSync(
            join(dir, "config"),
            "[profile assume]\nrole_arn = arn:aws:iam::123456789012:role/r\nsource_profile = base\n" +
              (profileRegion ? `region = ${profileRegion}\n` : ""),
          );
          writeFileSync(join(dir, "credentials"), "[base]\naws_access_key_id = AKIDBASE\naws_secret_access_key = s\n");
          await withEnv(
            {
              AWS_CONFIG_FILE: join(dir, "config"),
              AWS_SHARED_CREDENTIALS_FILE: join(dir, "credentials"),
              AWS_PROFILE: "assume",
              AWS_ENDPOINT_URL_STS: `http://127.0.0.1:${sts.port}`,
              AWS_REGION: envRegion,
              AWS_DEFAULT_REGION: undefined,
              AWS_ACCESS_KEY_ID: undefined,
              AWS_SECRET_ACCESS_KEY: undefined,
              AWS_SESSION_TOKEN: undefined,
              AWS_DEFAULT_PROFILE: undefined,
              AWS_WEB_IDENTITY_TOKEN_FILE: undefined,
              AWS_ROLE_ARN: undefined,
              AWS_ENDPOINT_URL: undefined,
              AWS_IGNORE_CONFIGURED_ENDPOINT_URLS: undefined,
              AWS_EC2_METADATA_DISABLED: "true",
            },
            () => login(srv.url),
          );
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
        expect(regions[regions.length - 1]).toBe(want);
        const headers = JSON.parse(decode(srv.lastRequest().iam_request_headers as string));
        expect(headers.Authorization[0]).toContain("Credential=AKIDASSUMED/");
      }
    } finally {
      sts.stop(true);
    }
    expect(regions.length).toBe(cases.length);
  });
});
