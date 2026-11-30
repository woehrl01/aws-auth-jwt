const STATUS_TEXT: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  402: "Payment Required",
  403: "Forbidden",
  404: "Not Found",
  405: "Method Not Allowed",
  406: "Not Acceptable",
  407: "Proxy Authentication Required",
  408: "Request Timeout",
  409: "Conflict",
  410: "Gone",
  411: "Length Required",
  412: "Precondition Failed",
  413: "Request Entity Too Large",
  414: "Request URI Too Long",
  415: "Unsupported Media Type",
  418: "I'm a teapot",
  421: "Misdirected Request",
  422: "Unprocessable Entity",
  425: "Too Early",
  426: "Upgrade Required",
  428: "Precondition Required",
  429: "Too Many Requests",
  431: "Request Header Fields Too Large",
  451: "Unavailable For Legal Reasons",
  500: "Internal Server Error",
  501: "Not Implemented",
  502: "Bad Gateway",
  503: "Service Unavailable",
  504: "Gateway Timeout",
  505: "HTTP Version Not Supported",
  507: "Insufficient Storage",
  508: "Loop Detected",
  511: "Network Authentication Required",
};

/**
 * Thrown when the server rejects a login (a non-2xx response).
 */
export class LoginError extends Error {
  override readonly name = "LoginError";
  /** HTTP status of the response, for example 401 when STS or the server's policy rejected the identity. */
  readonly statusCode: number;
  /** The (trimmed, truncated) response body, if any. Not to be confused with {@link Error.message}. */
  readonly body: string;

  constructor(statusCode: number, body: string, statusText = "") {
    const text = STATUS_TEXT[statusCode] ?? statusText;
    let msg = `aws-auth-jwt: login failed: ${statusCode}${text ? ` ${text}` : ""}`;
    if (body) msg += `: ${body}`;
    super(msg);
    this.statusCode = statusCode;
    this.body = body;
  }

  /** Whether retrying the same login may succeed (429 and 5xx). */
  get temporary(): boolean {
    return this.statusCode === 429 || this.statusCode >= 500;
  }
}

/**
 * Thrown when the caller's AWS credentials cannot be resolved or its Kubernetes service
 * account token cannot be read, before the server is contacted. Retrying rarely helps: the
 * AWS credential chain retries transient failures itself. The underlying error, if any, is
 * in {@link Error.cause}.
 */
export class CredentialsError extends Error {
  override readonly name = "CredentialsError";

  /** @param options.kubernetes The Kubernetes service account token failed, not AWS credentials. */
  constructor(detail: string, options?: { cause?: unknown; kubernetes?: boolean }) {
    const what = options?.kubernetes ? "credentials" : "AWS credentials";
    super(`aws-auth-jwt: no usable ${what}: ${detail}`, options);
  }
}
