import { describe, expect, test } from "bun:test";
import { parseExpiry, Token } from "../src/token.js";
import { fakeJWT, jwtWithPayload } from "./helpers.js";

describe("parseExpiry", () => {
  test("reads exp", () => {
    expect(parseExpiry(fakeJWT(1767323045_000, 1))?.getTime()).toBe(1767323045_000);
  });

  test("keeps fractional seconds", () => {
    expect(parseExpiry(jwtWithPayload('{"exp":1767323045.5}'))?.getTime()).toBe(1767323045_500);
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

describe("Token.valid", () => {
  test("checks expiry and value", () => {
    expect(new Token("x", null).valid()).toBe(true);
    expect(new Token("", null).valid()).toBe(false);
    expect(new Token("x", new Date(Date.now() + 60_000)).valid()).toBe(true);
    expect(new Token("x", new Date(Date.now() - 1)).valid()).toBe(false);
    expect(new Token("x", new Date(1000)).valid(999)).toBe(true);
  });
});
