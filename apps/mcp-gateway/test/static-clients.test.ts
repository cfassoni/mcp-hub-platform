/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  CHATGPT_ALLOWED_CALLBACK_ORIGINS,
  CHATGPT_ALLOWED_CALLBACK_PATH_PREFIX,
  CHATGPT_CLIENT_NAME,
  CHATGPT_STATIC_CLIENT_ID,
  STATIC_REDIRECT_URI_MAX_LENGTH,
  StaticClientValidationError,
  assertAllowedStaticRedirectUri,
  isAllowedStaticRedirectUri,
  isStaticClientId,
  resolveStaticClient,
} from '../src/index.js';

describe('static ChatGPT OAuth client resolution', () => {
  it('resolves exact client_id="chatgpt" and rejects unknown or non-exact IDs', () => {
    const client = resolveStaticClient(CHATGPT_STATIC_CLIENT_ID);
    expect(client).toEqual({
      clientId: 'chatgpt',
      kind: 'static',
      clientName: CHATGPT_CLIENT_NAME,
      allowedOrigins: [...CHATGPT_ALLOWED_CALLBACK_ORIGINS],
      allowedPathPrefix: CHATGPT_ALLOWED_CALLBACK_PATH_PREFIX,
      tokenEndpointAuthMethod: 'none',
    });
    expect(Object.isFrozen(client)).toBe(true);
    expect(Object.isFrozen(client?.allowedOrigins)).toBe(true);
    expect(isStaticClientId('chatgpt')).toBe(true);

    for (const invalidId of [
      '',
      'ChatGPT',
      ' chatgpt ',
      'chatgpt-2',
      'dcr_123',
      'https://claude.ai/client.json',
    ]) {
      expect(resolveStaticClient(invalidId)).toBeNull();
      expect(isStaticClientId(invalidId)).toBe(false);
    }
  });

  it('throws invalid_client when validating callback for an unknown static client_id', () => {
    expect(() =>
      assertAllowedStaticRedirectUri(
        'unknown-client',
        'https://chatgpt.com/aip/g-1/oauth/callback',
      ),
    ).toThrow(StaticClientValidationError);

    try {
      assertAllowedStaticRedirectUri(
        'unknown-client',
        'https://chatgpt.com/aip/g-1/oauth/callback',
      );
    } catch (error) {
      expect(error).toBeInstanceOf(StaticClientValidationError);
      expect((error as StaticClientValidationError).name).toBe('StaticClientValidationError');
      expect((error as StaticClientValidationError).code).toBe('invalid_client');
    }

    expect(
      isAllowedStaticRedirectUri('unknown-client', 'https://chatgpt.com/aip/g-1/oauth/callback'),
    ).toBe(false);
  });

  it('accepts official OpenAI /aip/ callback URIs on chat.openai.com and chatgpt.com', () => {
    const validCallbacks = [
      'https://chat.openai.com/aip/g-1234567890abcdef/oauth/callback',
      'https://chatgpt.com/aip/g-1234567890abcdef/oauth/callback',
      'https://chatgpt.com/aip/plugin-abc123/oauth/callback',
      'https://chatgpt.com/aip/g-123/oauth/callback?state=ok',
    ];

    for (const callbackUrl of validCallbacks) {
      const client = assertAllowedStaticRedirectUri('chatgpt', callbackUrl);
      expect(client.clientId).toBe('chatgpt');
      expect(client.kind).toBe('static');
      expect(isAllowedStaticRedirectUri('chatgpt', callbackUrl)).toBe(true);
    }
  });

  it('rejects non-HTTPS, lookalike origins, ports, credentials, fragments, and path traversal', () => {
    const invalidCallbacks = [
      '',
      `https://chatgpt.com/aip/${'a'.repeat(STATIC_REDIRECT_URI_MAX_LENGTH)}`,
      'https://chatgpt.com/aip/g-1/oauth/callback with spaces',
      'https://chatgpt.com/aip/g-1/oauth/callback\n',
      'https://chatgpt.com/aip/g-1/oauth/callback\u0000',
      'https://chatgpt.com/aip/g-1\\oauth/callback',
      'https://chatgpt.com/aip/g-1/oauth/callback#frag',
      'not-a-url',
      'http://chatgpt.com/aip/g-1/oauth/callback',
      'http://chat.openai.com/aip/g-1/oauth/callback',
      'javascript:alert(1)',
      'https://evil.com/aip/g-1/oauth/callback',
      'https://chatgpt.com.evil.com/aip/g-1/oauth/callback',
      'https://evil.chatgpt.com/aip/g-1/oauth/callback',
      'https://openai.com/aip/g-1/oauth/callback',
      'https://chatgpt.com:443/aip/g-1/oauth/callback',
      'https://chatgpt.com:8443/aip/g-1/oauth/callback',
      'https://user:pass@chatgpt.com/aip/g-1/oauth/callback',
      'https://CHATGPT.COM/aip/g-1/oauth/callback',
      'https://chatgpt.com/',
      'https://chatgpt.com/oauth/callback',
      'https://chatgpt.com/aip',
      'https://chatgpt.com/aip/',
      'https://chatgpt.com/aip/?x=1',
      'https://chatgpt.com/aip//oauth/callback',
      'https://chatgpt.com/aip/../oauth/callback',
      'https://chatgpt.com/aip/g-1/../../other',
      'https://chatgpt.com/aip/./g-1/oauth/callback',
      'https://chatgpt.com/aip/%2e%2e/other',
      'https://chatgpt.com/aip/%2e/g-1',
      'https://chatgpt.com/aip/g-1%2f..%2fother',
      'https://chatgpt.com/aip/g-1%5cother',
    ];

    for (const callbackUrl of invalidCallbacks) {
      expect(() => assertAllowedStaticRedirectUri('chatgpt', callbackUrl)).toThrow(
        StaticClientValidationError,
      );
      try {
        assertAllowedStaticRedirectUri('chatgpt', callbackUrl);
      } catch (error) {
        expect((error as StaticClientValidationError).code).toBe('invalid_redirect_uri');
      }
      expect(isAllowedStaticRedirectUri('chatgpt', callbackUrl)).toBe(false);
    }
  });

  it('keeps oauth/static-clients.ts free of node:*, process.env, Buffer, and v8 ignore comments', () => {
    const filePath = fileURLToPath(new URL('../src/oauth/static-clients.ts', import.meta.url));
    const source = readFileSync(filePath, 'utf8');

    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8 ignore/);
  });
});
