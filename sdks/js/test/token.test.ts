import { describe, expect, test } from "bun:test";
import { inspect } from "node:util";
import { parseExpiry, parseIssuedAt, Token } from "../src/token.js";
import { fakeJWT, jwtWithPayload } from "./helpers.js";

describe("parseExpiry", () => {
  test("reads exp", () => {
    expect(parseExpiry(fakeJWT(1767323045_000, 1))?.getTime()).toBe(1767323045_000);
  });

  test("keeps fractional seconds", () => {
    expect(parseExpiry(jwtWithPayload('{"exp":1767323045.5}'))?.getTime()).toBe(1767323045_500);
  });

  test("accepts exp up to 9999-12-31T23:59:59Z", () => {
    expect(parseExpiry(jwtWithPayload('{"exp":253402300799}'))?.toISOString()).toBe("9999-12-31T23:59:59.000Z");
  });

  test("tolerates padding", () => {
    const [h, p, s] = fakeJWT(1767323045_000, 1).split(".");
    const padded = p + "=".repeat((4 - (p!.length % 4)) % 4);
    expect(parseExpiry([h, padded, s].join("."))?.getTime()).toBe(1767323045_000);
  });

  const invalid: [string, string][] = [
    ["empty", ""],
    ["two parts", "a.b"],
    ["bad base64", "a.!!!.c"],
    ["no exp", "a.e30.c"],
    ["no exp (helper)", fakeJWT(null, 1)],
    ["zero", jwtWithPayload('{"exp":0}')],
    ["negative", jwtWithPayload('{"exp":-5}')],
    ["string", jwtWithPayload('{"exp":"1767323045"}')],
    ["huge", jwtWithPayload('{"exp":1e300}')],
    ["after 9999", jwtWithPayload('{"exp":253402300800}')],
    ["not finite", jwtWithPayload('{"exp":1e999}')],
    ["not an object", jwtWithPayload("42")],
    ["null", jwtWithPayload("null")],
    ["not json", jwtWithPayload("{")],
  ];
  for (const [name, tok] of invalid) {
    test(`no expiry: ${name}`, () => {
      expect(parseExpiry(tok)).toBeNull();
    });
  }
});

describe("parseIssuedAt", () => {
  test("reads iat like exp", () => {
    expect(parseIssuedAt(fakeJWT(null, 1, 1767323045_000))?.getTime()).toBe(1767323045_000);
    expect(parseIssuedAt(jwtWithPayload('{"iat":1767323045.5}'))?.getTime()).toBe(1767323045_500);
  });

  for (const payload of ['{"exp":1767323045}', '{"iat":"1767323045"}', '{"iat":0}', '{"iat":253402300800}']) {
    test(`no iat: ${payload}`, () => {
      expect(parseIssuedAt(jwtWithPayload(payload))).toBeNull();
    });
  }
});

describe("Token.valid", () => {
  test("checks expiry and value", () => {
    expect(new Token("x", null).valid()).toBe(true);
    expect(new Token("", null).valid()).toBe(false);
    expect(new Token("x", new Date(Date.now() + 60_000)).valid()).toBe(true);
    expect(new Token("x", new Date(Date.now() - 1)).valid()).toBe(false);
    expect(new Token("x", new Date(1000)).valid(999)).toBe(true);
  });
});

describe("Token redaction", () => {
  const secret = "eyJhbGciOiJub25lIn0.c2VjcmV0.c2ln";
  const tok = new Token(secret, new Date(Date.UTC(2026, 0, 2, 3, 4, 5)));

  test("keeps the value out of debug output", () => {
    for (const out of [
      inspect(tok),
      inspect({ nested: [tok] }, { depth: 5 }),
      JSON.stringify(tok),
      JSON.stringify({ tok }),
      String(tok),
      `${tok}`,
      JSON.stringify({ ...tok }),
      Object.keys(tok).join(","),
    ]) {
      expect(out).not.toContain(secret);
      expect(out).not.toContain("c2VjcmV0");
    }
    expect(inspect(tok)).toContain("REDACTED");
    expect(inspect(tok)).toContain("2026-01-02T03:04:05.000Z");
    expect(JSON.parse(JSON.stringify(tok))).toEqual({ value: "REDACTED", expiry: "2026-01-02T03:04:05.000Z" });
  });

  test("the value is still accessible", () => {
    expect(tok.value).toBe(secret);
    expect(tok.expiry?.getTime()).toBe(Date.UTC(2026, 0, 2, 3, 4, 5));
  });
});
