/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_OPAQUE_TOKEN_BYTES as INDEX_DEFAULT_OPAQUE_TOKEN_BYTES,
  PKCE_CODE_CHALLENGE_S256_LENGTH as INDEX_PKCE_CODE_CHALLENGE_S256_LENGTH,
  PKCE_CODE_CHALLENGE_S256_REGEX as INDEX_PKCE_CODE_CHALLENGE_S256_REGEX,
  PKCE_CODE_VERIFIER_MAX_LENGTH as INDEX_PKCE_CODE_VERIFIER_MAX_LENGTH,
  PKCE_CODE_VERIFIER_MIN_LENGTH as INDEX_PKCE_CODE_VERIFIER_MIN_LENGTH,
  PKCE_CODE_VERIFIER_REGEX as INDEX_PKCE_CODE_VERIFIER_REGEX,
  computeCodeChallengeS256 as indexComputeCodeChallengeS256,
  generateOpaqueToken as indexGenerateOpaqueToken,
  hashOpaqueToken as indexHashOpaqueToken,
  isValidCodeChallengeS256 as indexIsValidCodeChallengeS256,
  isValidCodeVerifier as indexIsValidCodeVerifier,
  verifyCodeChallengeS256 as indexVerifyCodeChallengeS256,
} from '../src/index.js';
import {
  DEFAULT_OPAQUE_TOKEN_BYTES,
  PKCE_CODE_CHALLENGE_S256_LENGTH,
  PKCE_CODE_CHALLENGE_S256_REGEX,
  PKCE_CODE_VERIFIER_MAX_LENGTH,
  PKCE_CODE_VERIFIER_MIN_LENGTH,
  PKCE_CODE_VERIFIER_REGEX,
  computeCodeChallengeS256,
  generateOpaqueToken,
  hashOpaqueToken,
  isValidCodeChallengeS256,
  isValidCodeVerifier,
  verifyCodeChallengeS256,
} from '../src/oauth/pkce.js';

// RFC 7636 Appendix B canonical test vector
const RFC7636_VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const RFC7636_CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

describe('PKCE S256 & opaque token cryptographic primitives', () => {
  it('exports ratified RFC 7636 constants and barrel re-exports from @mcphub/gateway', () => {
    expect(PKCE_CODE_VERIFIER_MIN_LENGTH).toBe(43);
    expect(PKCE_CODE_VERIFIER_MAX_LENGTH).toBe(128);
    expect(PKCE_CODE_VERIFIER_REGEX).toEqual(/^[A-Za-z0-9._~-]{43,128}$/);
    expect(PKCE_CODE_CHALLENGE_S256_LENGTH).toBe(43);
    expect(PKCE_CODE_CHALLENGE_S256_REGEX).toEqual(/^[A-Za-z0-9_-]{43}$/);
    expect(DEFAULT_OPAQUE_TOKEN_BYTES).toBe(32);

    expect(INDEX_PKCE_CODE_VERIFIER_MIN_LENGTH).toBe(PKCE_CODE_VERIFIER_MIN_LENGTH);
    expect(INDEX_PKCE_CODE_VERIFIER_MAX_LENGTH).toBe(PKCE_CODE_VERIFIER_MAX_LENGTH);
    expect(INDEX_PKCE_CODE_VERIFIER_REGEX).toEqual(PKCE_CODE_VERIFIER_REGEX);
    expect(INDEX_PKCE_CODE_CHALLENGE_S256_LENGTH).toBe(PKCE_CODE_CHALLENGE_S256_LENGTH);
    expect(INDEX_PKCE_CODE_CHALLENGE_S256_REGEX).toEqual(PKCE_CODE_CHALLENGE_S256_REGEX);
    expect(INDEX_DEFAULT_OPAQUE_TOKEN_BYTES).toBe(DEFAULT_OPAQUE_TOKEN_BYTES);

    expect(indexIsValidCodeVerifier).toBe(isValidCodeVerifier);
    expect(indexIsValidCodeChallengeS256).toBe(isValidCodeChallengeS256);
    expect(indexComputeCodeChallengeS256).toBe(computeCodeChallengeS256);
    expect(indexVerifyCodeChallengeS256).toBe(verifyCodeChallengeS256);
    expect(indexGenerateOpaqueToken).toBe(generateOpaqueToken);
    expect(indexHashOpaqueToken).toBe(hashOpaqueToken);
  });

  it('validates code_verifier length boundaries (43..128) and RFC 7636 unreserved characters', () => {
    expect(isValidCodeVerifier(RFC7636_VERIFIER)).toBe(true);
    expect(isValidCodeVerifier('a'.repeat(43))).toBe(true);
    expect(isValidCodeVerifier('A'.repeat(128))).toBe(true);
    expect(isValidCodeVerifier(`AZaz09._~-${'x'.repeat(33)}`)).toBe(true);

    // Boundary failures
    expect(isValidCodeVerifier('')).toBe(false);
    expect(isValidCodeVerifier('a'.repeat(42))).toBe(false);
    expect(isValidCodeVerifier('a'.repeat(129))).toBe(false);

    // Disallowed characters (even at valid 43-char length)
    for (const disallowedChar of ['+', '/', '=', ' ', '\n', '\u0000', '%', '?']) {
      expect(isValidCodeVerifier(`${'a'.repeat(42)}${disallowedChar}`)).toBe(false);
    }

    // Non-string guard at runtime
    expect(isValidCodeVerifier(null as unknown as string)).toBe(false);
    expect(isValidCodeVerifier(123 as unknown as string)).toBe(false);
  });

  it('validates strict 43-char unpadded Base64url S256 code_challenge syntax', () => {
    expect(isValidCodeChallengeS256(RFC7636_CHALLENGE)).toBe(true);
    expect(isValidCodeChallengeS256('A0-_'.repeat(10) + 'abc')).toBe(true);

    expect(isValidCodeChallengeS256('')).toBe(false);
    expect(isValidCodeChallengeS256('a'.repeat(42))).toBe(false);
    expect(isValidCodeChallengeS256('a'.repeat(44))).toBe(false);

    for (const disallowedChar of ['+', '/', '=', '.', '~', ' ', '\n']) {
      expect(isValidCodeChallengeS256(`${'a'.repeat(42)}${disallowedChar}`)).toBe(false);
    }

    expect(isValidCodeChallengeS256(undefined as unknown as string)).toBe(false);
  });

  it('computes the canonical RFC 7636 Appendix B S256 challenge and rejects invalid verifiers', async () => {
    await expect(computeCodeChallengeS256(RFC7636_VERIFIER)).resolves.toBe(RFC7636_CHALLENGE);

    const minVerifierChallenge = await computeCodeChallengeS256('a'.repeat(43));
    expect(isValidCodeChallengeS256(minVerifierChallenge)).toBe(true);
    expect(minVerifierChallenge).toHaveLength(43);

    const maxVerifierChallenge = await computeCodeChallengeS256(
      'Z._~-0123456789'.repeat(8) + 'abcdefgh',
    );
    expect(isValidCodeChallengeS256(maxVerifierChallenge)).toBe(true);
    expect(maxVerifierChallenge).toHaveLength(43);

    for (const invalidVerifier of [
      '',
      'a'.repeat(42),
      'a'.repeat(129),
      `${'a'.repeat(42)}+`,
      `${'a'.repeat(42)}/`,
      `${'a'.repeat(42)}=`,
    ]) {
      await expect(computeCodeChallengeS256(invalidVerifier)).rejects.toThrow(RangeError);
    }
  });

  it('verifies PKCE S256 pairs in constant time and returns false for mismatches or invalid formats', async () => {
    await expect(verifyCodeChallengeS256(RFC7636_VERIFIER, RFC7636_CHALLENGE)).resolves.toBe(true);

    const verifier128 = `v._~-${'X'.repeat(123)}`;
    const challenge128 = await computeCodeChallengeS256(verifier128);
    await expect(verifyCodeChallengeS256(verifier128, challenge128)).resolves.toBe(true);

    // Mismatched valid verifier / challenge (single char diff at start, middle, end)
    const diffStart = `${RFC7636_VERIFIER.startsWith('d') ? 'e' : 'd'}${RFC7636_VERIFIER.slice(1)}`;
    const diffEnd = `${RFC7636_VERIFIER.slice(0, -1)}${RFC7636_VERIFIER.endsWith('k') ? 'l' : 'k'}`;
    await expect(verifyCodeChallengeS256(diffStart, RFC7636_CHALLENGE)).resolves.toBe(false);
    await expect(verifyCodeChallengeS256(diffEnd, RFC7636_CHALLENGE)).resolves.toBe(false);
    await expect(verifyCodeChallengeS256('b'.repeat(43), RFC7636_CHALLENGE)).resolves.toBe(false);

    // Invalid formats return false without throwing
    await expect(verifyCodeChallengeS256('short', RFC7636_CHALLENGE)).resolves.toBe(false);
    await expect(verifyCodeChallengeS256(`${'a'.repeat(42)}+`, RFC7636_CHALLENGE)).resolves.toBe(
      false,
    );
    await expect(verifyCodeChallengeS256(RFC7636_VERIFIER, 'too-short')).resolves.toBe(false);
    await expect(verifyCodeChallengeS256(RFC7636_VERIFIER, `${'a'.repeat(42)}=`)).resolves.toBe(
      false,
    );
    await expect(verifyCodeChallengeS256('', '')).resolves.toBe(false);
  });

  it('generates cryptographically random unpadded Base64url opaque tokens within 16..256 byte bounds', () => {
    const tokenA = generateOpaqueToken();
    const tokenB = generateOpaqueToken();
    expect(tokenA).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(tokenB).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(tokenA).not.toBe(tokenB);

    const token16 = generateOpaqueToken(16);
    expect(token16).toMatch(/^[A-Za-z0-9_-]{22}$/);

    const token24 = generateOpaqueToken(24);
    expect(token24).toMatch(/^[A-Za-z0-9_-]{32}$/);

    const token64 = generateOpaqueToken(64);
    expect(token64).toMatch(/^[A-Za-z0-9_-]{86}$/);

    const token256 = generateOpaqueToken(256);
    expect(token256).toMatch(/^[A-Za-z0-9_-]{342}$/);

    for (const badBytes of [-1, 0, 1, 15, 257, 16.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => generateOpaqueToken(badBytes)).toThrow(RangeError);
    }
  });

  it('hashes opaque tokens into deterministic lowercase 64-char SHA-256 hex digests', async () => {
    await expect(hashOpaqueToken('abc')).resolves.toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );

    const token = generateOpaqueToken();
    const hash1 = await hashOpaqueToken(token);
    const hash2 = await hashOpaqueToken(token);
    expect(hash1).toMatch(/^[0-9a-f]{64}$/);
    expect(hash1).toBe(hash2);

    await expect(hashOpaqueToken('')).rejects.toThrow(RangeError);
    await expect(hashOpaqueToken(null as unknown as string)).rejects.toThrow(RangeError);
  });

  it('keeps oauth/pkce.ts free of node:*, process.env, Buffer, and v8 ignore comments', () => {
    const filePath = fileURLToPath(new URL('../src/oauth/pkce.ts', import.meta.url));
    const source = readFileSync(filePath, 'utf8');

    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8\s+ignore/);
  });
});
