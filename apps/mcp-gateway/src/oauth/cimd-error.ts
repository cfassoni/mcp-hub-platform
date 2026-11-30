/** Discriminated machine-readable failure codes emitted by CIMD & Anti-SSRF validation. */
export type CimdErrorCode =
  | 'INVALID_CLIENT_ID'
  | 'SSRF_BLOCKED'
  | 'DNS_RESOLUTION_FAILED'
  | 'INVALID_REDIRECT'
  | 'TOO_MANY_REDIRECTS'
  | 'FETCH_TIMEOUT'
  | 'FETCH_ABORTED'
  | 'FETCH_FAILED'
  | 'INVALID_CONTENT_TYPE'
  | 'PAYLOAD_TOO_LARGE'
  | 'INVALID_METADATA'
  | 'CIMD_CLIENT_CONFLICT';

/**
 * Zero-leakage error boundary for CIMD URL, Anti-SSRF, fetch, and metadata validation failures.
 * Never retains a `cause` property and never leaks upstream bodies, headers, DNS answers, or IPs.
 */
export class CimdValidationError extends Error {
  override readonly name = 'CimdValidationError';
  readonly code: CimdErrorCode;

  constructor(code: CimdErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}
