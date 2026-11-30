import { describe, expect, test } from "bun:test";
import { IAM_SERVER_ID_HEADER, signedLoginData, STS_ENDPOINT, STS_LOGIN_BODY } from "../src/sign.js";
import { decode } from "./helpers.js";

function headers(data: Record<string, string>): Record<string, string[]> {
  return JSON.parse(decode(data.iam_request_headers!));
}

describe("signedLoginData", () => {
  test("builds the login request parts", async () => {
    const creds = { accessKeyId: "AKIDEXAMPLE", secretAccessKey: "secret", sessionToken: "session-token" };
    const data = await signedLoginData(creds, new Date(Date.UTC(2026, 0, 2, 3, 4, 5)));

    expect(data.iam_http_request_method).toBe("POST");
    expect(decode(data.iam_request_url!)).toBe(STS_ENDPOINT);
    expect(decode(data.iam_request_body!)).toBe(STS_LOGIN_BODY);

    const h = headers(data);
    expect(h.Authorization![0]).toStartWith(
      "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20260102/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token,",
    );
    expect(h["X-Amz-Date"]).toEqual(["20260102T030405Z"]);
    expect(h["X-Amz-Security-Token"]).toEqual(["session-token"]);
    expect(h["Content-Type"]).toEqual(["application/x-www-form-urlencoded; charset=utf-8"]);
    expect(h[IAM_SERVER_ID_HEADER]).toBeUndefined();
    expect(Object.keys(h).sort()).toEqual(["Authorization", "Content-Type", "X-Amz-Date", "X-Amz-Security-Token"]);
  });

  test("signs the IAM server ID header", async () => {
    const data = await signedLoginData({ accessKeyId: "AKIDEXAMPLE", secretAccessKey: "secret" }, new Date(), "my-server");
    const h = headers(data);
    expect(h[IAM_SERVER_ID_HEADER]).toEqual(["my-server"]);
    expect(h["X-Amz-Security-Token"]).toBeUndefined();
    expect(h.Authorization![0]).toContain("SignedHeaders=content-length;content-type;host;x-amz-date;x-vault-aws-iam-server-id,");
  });

  // generated with the Go SDK's signedLoginData, see sdks/SPEC.md
  describe("matches the Go SDK fixture", () => {
    const creds = {
      accessKeyId: "AKIDEXAMPLE",
      secretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
      sessionToken: "session-token-example",
    };
    const signingDate = new Date("2026-11-30T12:00:00Z");
    const cases: [string, string | undefined, string][] = [
      [
        "without server ID",
        undefined,
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token, Signature=3a5b9da8903b824aa09753aefcc9ff57c5078b49102ded8da20c67a10d630365",
      ],
      [
        "with server ID",
        "auth.example.com",
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261130/us-east-1/sts/aws4_request, SignedHeaders=content-length;content-type;host;x-amz-date;x-amz-security-token;x-vault-aws-iam-server-id, Signature=faf96fdb677bbfcce8e840b6ef68c58944f6a5d4dd769583c2d3d5249ff0a38d",
      ],
    ];
    for (const [name, serverId, authorization] of cases) {
      test(name, async () => {
        const data = await signedLoginData(creds, signingDate, serverId);
        expect(data.iam_request_url).toBe("aHR0cHM6Ly9zdHMuYW1hem9uYXdzLmNvbS8=");
        expect(data.iam_request_body).toBe("QWN0aW9uPUdldENhbGxlcklkZW50aXR5JlZlcnNpb249MjAxMS0wNi0xNQ==");
        const h = headers(data);
        expect(h.Authorization).toEqual([authorization]);
        expect(h["X-Amz-Date"]).toEqual(["20261130T120000Z"]);
        expect(h["X-Amz-Security-Token"]).toEqual(["session-token-example"]);
        if (serverId) expect(h[IAM_SERVER_ID_HEADER]).toEqual([serverId]);
      });
    }
  });
});
