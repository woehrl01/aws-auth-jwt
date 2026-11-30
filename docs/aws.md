# AWS identities

Any AWS principal that can call `sts:GetCallerIdentity` can get a token: IAM roles of EC2 instances, EKS pods (IRSA / Pod Identity), Lambda functions and ECS tasks, assumed role sessions and IAM users. `GetCallerIdentity` needs no IAM permission, so nothing has to be granted.

## How a login is verified

1. The client signs an `sts:GetCallerIdentity` request with its AWS credentials (SigV4) but doesn't send it. It sends the signed request's method, URL, body and headers to `PUT /v1/auth/aws/login` instead (format in [the API reference](api.md#aws-login)). The credentials themselves never leave the client.
2. The server checks the request's shape (only `GetCallerIdentity`, only known `X-Amz-*` headers, the [IAM server ID](#replay-protection-with-an-iam-server-id) if configured) and decodes the account from the access key id for the [precheck](policies.md#precheck).
3. The policy's `precheck` decides whether the request may be sent to STS.
4. The server forwards the request to STS. Only STS can validate the signature, so a valid answer proves that the caller holds the credentials of the returned identity. Network errors, `429` and `5xx` answers are retried up to 3 times (after 0.5s, 1s and 2s); the whole STS round trip is bounded to 10 seconds. If STS rejects the request or can't be reached, the login fails with `401`.
5. If an account was decoded from the access key id, it must be the account STS returned.
6. The policy's `allow` and `claims` decide about the verified identity, and the server signs the token.

A signed request is valid at STS for about 15 minutes. Anyone who obtains it within that time can replay it, see [Replay protection](#replay-protection-with-an-iam-server-id).

## The verified identity

From the STS answer, the server derives (as `input.sts` for the policy and as claims of the token):

| Policy input        | Token claim    | Value |
| ------------------- | -------------- | ----- |
| `input.sts.arn`     | `sub`          | The canonical ARN. An assumed role session (`arn:aws:sts::<account>:assumed-role/<role>/<session>`) becomes `arn:aws:iam::<account>:role/<role>`. Paths are dropped, also from IAM user ARNs. |
| `input.sts.account_id` | `account_id` | The account id. |
| `input.sts.user_id` | `user_id`      | The unique id of the role or user (`AROA…`, `AIDA…`), without the session name. |
| -                   | `display_name` | `<role>/<session>` for assumed role sessions, otherwise the name of the user or role. |

The role session name is therefore only available in `display_name`, not to the policy.

## Account id in the precheck

The precheck runs before STS is called, so the identity isn't verified yet. To let it reject foreign accounts without an STS call anyway, the server decodes the account id from the access key id in the signed request (`Credential=` of the `Authorization` header, or `X-Amz-Credential` of a presigned URL):

- AWS encodes the account in access key ids starting with `AKIA` (long-term keys) or `ASIA` (temporary credentials) created since 2019. The server decodes it offline and passes it as `input.aws.account_id`, with `input.aws.account_id_known: true`.
- For older keys and other key ids, `account_id` is `""` and `account_id_known` is `false`.
- After STS has verified the request, a decoded account must be the account STS returned, otherwise the login is denied. STS emulators with random key ids may produce key ids that decode to another account; those logins are denied.

The access key id is chosen by the client, so `input.aws.account_id` only says which account the caller *claims*. Check `input.sts.account_id` in `allow`. Policy examples are in [Policies](policies.md#precheck).

## Replay protection with an IAM server ID

A signed login request could be replayed by anyone who receives it while it is valid, including another service that accepts the same login API. Set `IAM_SERVER_ID` (chart: `jwt.iamServerId`), e.g. to the server's host name, to bind requests to this server: the request must then contain the `X-Vault-AWS-IAM-Server-ID` header with exactly that value, and the header must be covered by the signature (listed in `SignedHeaders` of the `Authorization` header, or in `X-Amz-SignedHeaders` of a presigned URL). Clients pass the value with `WithIAMServerID` (Go), `--iam-server-id` (CLI) or the `iamServerId` / `IamServerId` options of the other SDKs.

Presigned `GET` logins with an `X-Amz-Expires` parameter are rejected, because it would let the signer extend the replay window to up to 7 days.

## Supported STS endpoint

The server only talks to the **global STS endpoint**, `https://sts.amazonaws.com`. It takes only the path and query from the signed URL, so a request can't redirect it elsewhere, and it doesn't follow redirects. The `Host` header is sent as signed. Requests must therefore be signed for `sts.amazonaws.com` in region `us-east-1`, which all SDKs do whatever region the caller is configured for. A request signed for a regional endpoint is still sent to the global one and fails there.

- The server needs outbound HTTPS access to `sts.amazonaws.com`. It needs no AWS credentials of its own.
- AWS China (`aws-cn`) and AWS GovCloud (`aws-us-gov`) aren't supported: their identities can't be verified through the global endpoint.
