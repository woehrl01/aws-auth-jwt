import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CredentialsError, DEFAULT_KUBERNETES_TOKEN_FILE, login, TokenSource } from "../src/index.js";
import { FakeServer, fakeJWT, issue, tokenResponse } from "./helpers.js";

const KUBERNETES_LOGIN_PATH = "/v1/auth/kubernetes/login";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "aws-auth-jwt-k8s-"));
  dirs.push(dir);
  return dir;
}

function writeTokenFile(content: string): string {
  const file = join(tempDir(), "token");
  writeFileSync(file, content, { mode: 0o600 });
  return file;
}

/** A credential provider that fails the test if it is asked. */
let awsCalls = 0;
const noAWS = async () => {
  awsCalls++;
  throw new Error("AWS credentials must not be resolved");
};

describe("Kubernetes login", () => {
  test("sends the service account token", async () => {
    const exp = Math.floor((Date.now() + 3600_000) / 1000) * 1000;
    const srv = new FakeServer((_req, n) => tokenResponse(fakeJWT(exp, n)));
    const file = writeTokenFile("sa-token-1\n");
    awsCalls = 0;

    const tok = await login(srv.url + "/prefix", {
      kubernetesTokenFile: file,
      credentials: noAWS,
      audience: "aud1",
      claims: { team: "x" },
    });

    expect(srv.methods[0]).toBe("PUT");
    expect(srv.paths[0]).toBe("/prefix" + KUBERNETES_LOGIN_PATH);
    expect(srv.headers[0]!.get("content-type")).toBe("application/json");
    expect(srv.headers[0]!.get("accept")).toBe("application/json");
    expect(srv.lastRequest()).toEqual({ jwt: "sa-token-1", audience: "aud1", role: "aud1", team: "x" });
    expect(tok.value).toBe(fakeJWT(exp, 1));
    expect(tok.expiry?.getTime()).toBe(exp);
    expect(awsCalls).toBe(0);

    // the token file is read on every login, as the kubelet rotates it
    writeFileSync(file, "sa-token-2");
    await login(srv.url, { kubernetesTokenFile: file, credentials: noAWS });
    expect(srv.lastRequest().jwt).toBe("sa-token-2");
    expect(srv.lastRequest().audience).toBe("generic");
    expect(awsCalls).toBe(0);
  });

  test("an unreadable or empty token file is a CredentialsError before any I/O", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    awsCalls = 0;
    for (const file of [join(tempDir(), "missing"), writeTokenFile(" \n")]) {
      const err = await login(srv.url, { kubernetesTokenFile: file, credentials: noAWS }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(CredentialsError);
      expect((err as Error).message).toStartWith("aws-auth-jwt: ");
      expect((err as Error).message).toContain(file);
    }
    expect(srv.logins).toBe(0);
    expect(awsCalls).toBe(0);
  });

  test("jwt is a reserved claim name", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    const file = writeTokenFile("x");
    await expect(login(srv.url, { kubernetesTokenFile: file, claims: { jwt: "other" } })).rejects.toThrow(
      /aws-auth-jwt: claim name "jwt" is reserved/,
    );
    expect(srv.logins).toBe(0);
  });

  test("works with TokenSource", async () => {
    const srv = new FakeServer(issue(Date.now, 3600_000));
    const file = writeTokenFile("sa-token");
    const ts = new TokenSource(srv.url, { kubernetesTokenFile: file, credentials: noAWS });
    const first = await ts.token();
    expect(await ts.token()).toBe(first);
    expect(srv.logins).toBe(1);
    expect(srv.paths[0]).toBe(KUBERNETES_LOGIN_PATH);
    expect(srv.lastRequest().jwt).toBe("sa-token");
  });

  test("exports the conventional token path", () => {
    expect(DEFAULT_KUBERNETES_TOKEN_FILE).toBe("/var/run/secrets/aws-auth-jwt/token");
  });
});
