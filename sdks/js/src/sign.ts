import { Sha256 } from "@aws-crypto/sha256-js";
import { HttpRequest } from "@smithy/protocol-http";
import { SignatureV4 } from "@smithy/signature-v4";
import type { AwsCredentialIdentity } from "@smithy/types";

// The server forwards the signed request to the global STS endpoint, so it must be
// signed for that host and us-east-1, whatever region the caller uses.
export const STS_ENDPOINT = "https://sts.amazonaws.com/";
const STS_HOST = "sts.amazonaws.com";
const STS_REGION = "us-east-1";
export const STS_LOGIN_BODY = "Action=GetCallerIdentity&Version=2011-06-15";
const CONTENT_TYPE = "application/x-www-form-urlencoded; charset=utf-8";

/** Binds a signed login request to a server (see the server's IAM_SERVER_ID). */
export const IAM_SERVER_ID_HEADER = "X-Vault-AWS-IAM-Server-ID";

export type LoginData = Record<string, string>;

function base64(s: string): string {
  const bytes = new TextEncoder().encode(s);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/**
 * Builds a signed, never executed sts:GetCallerIdentity request and returns its parts in
 * the format of the login endpoint. If iamServerId is not empty, it is added as signed
 * X-Vault-AWS-IAM-Server-ID header.
 */
export async function signedLoginData(
  credentials: AwsCredentialIdentity,
  signingDate: Date,
  iamServerId?: string,
): Promise<LoginData> {
  const headers: Record<string, string> = {
    host: STS_HOST,
    "content-length": String(new TextEncoder().encode(STS_LOGIN_BODY).length),
    "content-type": CONTENT_TYPE,
  };
  if (iamServerId) {
    // set before signing, so the header is part of the signature
    headers[IAM_SERVER_ID_HEADER.toLowerCase()] = iamServerId;
  }

  const signer = new SignatureV4({
    credentials,
    region: STS_REGION,
    service: "sts",
    sha256: Sha256,
    // no x-amz-content-sha256 header, like the Go SDK
    applyChecksum: false,
    uriEscapePath: true,
  });
  let signed: HttpRequest;
  try {
    signed = (await signer.sign(
      new HttpRequest({
        method: "POST",
        protocol: "https:",
        hostname: STS_HOST,
        path: "/",
        headers,
        body: STS_LOGIN_BODY,
      }),
      { signingDate },
    )) as HttpRequest;
  } catch (err) {
    throw new Error(`aws-auth-jwt: sign STS request: ${(err as Error)?.message ?? err}`, { cause: err });
  }

  const get = (name: string): string | undefined => {
    for (const [k, v] of Object.entries(signed.headers)) {
      if (k.toLowerCase() === name.toLowerCase()) return v;
    }
    return undefined;
  };
  // the header names the Go SDK sends; host and content-length are derived by the server
  const out: Record<string, string[]> = {};
  for (const name of ["Authorization", "Content-Type", "X-Amz-Date", "X-Amz-Security-Token", IAM_SERVER_ID_HEADER]) {
    const v = get(name);
    if (v !== undefined) out[name] = [v];
  }

  return {
    iam_http_request_method: "POST",
    iam_request_url: base64(STS_ENDPOINT),
    iam_request_headers: base64(JSON.stringify(out)),
    iam_request_body: base64(STS_LOGIN_BODY),
  };
}
