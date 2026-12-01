export const PKCE_CODE_VERIFIER_MIN_LENGTH = 43;
export const PKCE_CODE_VERIFIER_MAX_LENGTH = 128;
export const PKCE_CODE_VERIFIER_REGEX = /^[A-Za-z0-9._~-]{43,128}$/;
export const PKCE_CODE_CHALLENGE_S256_LENGTH = 43;
export const PKCE_CODE_CHALLENGE_S256_REGEX = /^[A-Za-z0-9_-]{43}$/;
export const DEFAULT_OPAQUE_TOKEN_BYTES = 32;

const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function encodeBase64Url(bytes: Uint8Array): string {
  const len = bytes.length;
  const rem = len % 3;
  const fullLimit = len - rem;
  const outLength = (fullLimit / 3) * 4 + (rem === 0 ? 0 : rem + 1);
  const out = new Uint8Array(outLength);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);

  let inIndex = 0;
  let outIndex = 0;

  while (inIndex < fullLimit) {
    const triplet =
      (view.getUint8(inIndex) << 16) |
      (view.getUint8(inIndex + 1) << 8) |
      view.getUint8(inIndex + 2);
    out[outIndex] = BASE64URL_ALPHABET.charCodeAt((triplet >>> 18) & 0x3f);
    out[outIndex + 1] = BASE64URL_ALPHABET.charCodeAt((triplet >>> 12) & 0x3f);
    out[outIndex + 2] = BASE64URL_ALPHABET.charCodeAt((triplet >>> 6) & 0x3f);
    out[outIndex + 3] = BASE64URL_ALPHABET.charCodeAt(triplet & 0x3f);
    inIndex += 3;
    outIndex += 4;
  }

  if (rem === 1) {
    const b0 = view.getUint8(inIndex);
    out[outIndex] = BASE64URL_ALPHABET.charCodeAt(b0 >>> 2);
    out[outIndex + 1] = BASE64URL_ALPHABET.charCodeAt((b0 & 0x03) << 4);
  } else if (rem === 2) {
    const b0 = view.getUint8(inIndex);
    const b1 = view.getUint8(inIndex + 1);
    out[outIndex] = BASE64URL_ALPHABET.charCodeAt(b0 >>> 2);
    out[outIndex + 1] = BASE64URL_ALPHABET.charCodeAt(((b0 & 0x03) << 4) | (b1 >>> 4));
    out[outIndex + 2] = BASE64URL_ALPHABET.charCodeAt((b1 & 0x0f) << 2);
  }

  return textDecoder.decode(out);
}

/** Validates an RFC 7636 §4.1 PKCE `code_verifier` (43..128 unreserved characters). */
export function isValidCodeVerifier(verifier: string): boolean {
  return typeof verifier === 'string' && PKCE_CODE_VERIFIER_REGEX.test(verifier);
}

/** Validates a strict 43-character unpadded Base64url PKCE `S256` `code_challenge`. */
export function isValidCodeChallengeS256(challenge: string): boolean {
  return typeof challenge === 'string' && PKCE_CODE_CHALLENGE_S256_REGEX.test(challenge);
}

/** Computes the RFC 7636 `S256` unpadded Base64url challenge for a valid `code_verifier`. */
export async function computeCodeChallengeS256(codeVerifier: string): Promise<string> {
  if (!isValidCodeVerifier(codeVerifier)) {
    throw new RangeError(
      'code_verifier must satisfy RFC 7636 length (43..128) and character rules',
    );
  }

  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(codeVerifier));
  return encodeBase64Url(new Uint8Array(digest));
}

/** Verifies a PKCE `code_verifier` against an expected `S256` `code_challenge` in constant time. */
export async function verifyCodeChallengeS256(
  codeVerifier: string,
  expectedChallenge: string,
): Promise<boolean> {
  if (!isValidCodeVerifier(codeVerifier) || !isValidCodeChallengeS256(expectedChallenge)) {
    return false;
  }

  const computed = await computeCodeChallengeS256(codeVerifier);
  let diff = 0;
  for (let i = 0; i < PKCE_CODE_CHALLENGE_S256_LENGTH; i += 1) {
    diff |= computed.charCodeAt(i) ^ expectedChallenge.charCodeAt(i);
  }
  return diff === 0;
}

/** Generates a cryptographically random unpadded Base64url opaque token (`16..256` bytes). */
export function generateOpaqueToken(byteLength = DEFAULT_OPAQUE_TOKEN_BYTES): string {
  if (!Number.isSafeInteger(byteLength) || byteLength < 16 || byteLength > 256) {
    throw new RangeError('Opaque token byteLength must be an integer between 16 and 256');
  }

  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return encodeBase64Url(bytes);
}

/** Hashes an opaque token into a lowercase 64-character SHA-256 hex digest. */
export async function hashOpaqueToken(raw: string): Promise<string> {
  if (typeof raw !== 'string' || raw.length === 0) {
    throw new RangeError('Opaque token must be a non-empty string');
  }

  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(raw));
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}
