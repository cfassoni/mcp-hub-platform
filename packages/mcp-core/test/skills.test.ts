/// <reference types="node" />
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_SKILLS_CACHE_TTL_MS,
  MCP_SKILLS_EXTENSION_ID,
  SKILL_COMPATIBILITY_MAX_LENGTH,
  SKILL_DESCRIPTION_MAX_LENGTH,
  SKILL_DIGEST_REGEX,
  SKILL_ENTRY_FILENAME,
  SKILL_NAME_MAX_LENGTH,
  SKILL_NAME_REGEX,
  SKILL_URI_SCHEME,
  assertValidSkillName,
  assertValidSkillRelativePath,
  buildSkillEntry,
  buildSkillUri,
  computeSha256Digest,
  createStaticSkillDefinition,
  isValidSkillName,
  isValidSkillRelativePath,
  renderSkillMarkdown,
  type CreateStaticSkillInput,
  type SkillCacheScope,
  type SkillDefinition,
  type SkillEntry,
  type SkillFileDefinition,
  type SkillFrontmatter,
  type SkillResourceManifest,
} from '../src/index.js';

const CORE_CONTRACTS_SKILLS_PATH = fileURLToPath(
  new URL('../src/contracts/skills.ts', import.meta.url),
);
const CORE_SKILL_HELPERS_PATH = fileURLToPath(
  new URL('../src/skills/skill-helpers.ts', import.meta.url),
);

function nodeSha256Digest(text: string): string {
  const bytes = new TextEncoder().encode(text);
  return `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
}

describe('SEP-2640 MCP Skills core contracts & helpers', () => {
  it('exposes canonical SEP-2640 constants', () => {
    expect(MCP_SKILLS_EXTENSION_ID).toBe('io.modelcontextprotocol/skills');
    expect(SKILL_URI_SCHEME).toBe('skill://');
    expect(SKILL_ENTRY_FILENAME).toBe('SKILL.md');
    expect(SKILL_NAME_MAX_LENGTH).toBe(64);
    expect(SKILL_DESCRIPTION_MAX_LENGTH).toBe(1024);
    expect(SKILL_COMPATIBILITY_MAX_LENGTH).toBe(500);
    expect(DEFAULT_SKILLS_CACHE_TTL_MS).toBe(300_000);
    expect(SKILL_NAME_REGEX.test('fiainvest-rotina-diaria')).toBe(true);
    expect(SKILL_DIGEST_REGEX.test(`sha256:${'a'.repeat(64)}`)).toBe(true);
    expect(SKILL_DIGEST_REGEX.test(`sha256:${'A'.repeat(64)}`)).toBe(false);
  });

  it('validates skill names (1..64 lowercase ASCII slugs, no leading/trailing/double hyphens)', () => {
    const validNames = [
      'a',
      '0',
      'a1',
      'fiainvest-rotina-diaria',
      'skill-123-abc',
      'a'.repeat(SKILL_NAME_MAX_LENGTH),
    ];
    for (const name of validNames) {
      expect(isValidSkillName(name)).toBe(true);
      expect(assertValidSkillName(name)).toBe(name);
    }

    const invalidNames = [
      '',
      'a'.repeat(SKILL_NAME_MAX_LENGTH + 1),
      'Fiainvest',
      'UPPERCASE',
      '-leading',
      'trailing-',
      'double--hyphen',
      'under_score',
      'with space',
      'ação',
      'slash/name',
    ];
    for (const name of invalidNames) {
      expect(isValidSkillName(name)).toBe(false);
      expect(() => assertValidSkillName(name)).toThrow(TypeError);
    }
  });

  it('validates skill relative paths and rejects traversal/query/fragment/control chars', () => {
    const validPaths = [
      'SKILL.md',
      'references/guide.md',
      'references/nested/regras-opcoes-b3.md',
      'assets/schema_v1.json',
    ];
    for (const path of validPaths) {
      expect(isValidSkillRelativePath(path)).toBe(true);
      expect(assertValidSkillRelativePath(path)).toBe(path);
    }

    const invalidPaths = [
      '',
      '.',
      '..',
      'a/../b',
      './SKILL.md',
      '/leading.md',
      'trailing/',
      'a//b.md',
      'a\\b.md',
      'a?query=1',
      'a#fragment',
      'a\x00b.md',
      'a\nb.md',
      'a\x7fb.md',
      'with space.md',
    ];
    for (const path of invalidPaths) {
      expect(isValidSkillRelativePath(path)).toBe(false);
      expect(() => assertValidSkillRelativePath(path)).toThrow(TypeError);
    }
  });

  it('builds canonical skill:// URIs for SKILL.md default and supporting paths', () => {
    expect(buildSkillUri('fiainvest-rotina-diaria')).toBe(
      'skill://fiainvest-rotina-diaria/SKILL.md',
    );
    expect(buildSkillUri('fiainvest-rotina-diaria', 'references/mapa-ferramentas.md')).toBe(
      'skill://fiainvest-rotina-diaria/references/mapa-ferramentas.md',
    );

    expect(() => buildSkillUri('-invalid')).toThrow(TypeError);
    expect(() => buildSkillUri('valid-skill', '../secret.md')).toThrow(TypeError);
  });

  it('renders deterministic YAML 1.2 frontmatter with JSON-escaped scalars and normalized CRLF body', () => {
    const frontmatter: SkillFrontmatter = {
      description: '  Rotina diária: "ações", opções & notificações\ncom acentuação.  ',
      name: 'fiainvest-rotina-diaria',
      compatibility: '  MCP Gateway 2026-07-28  ',
      license: 'Proprietary',
      'allowed-tools': 'obter_acoes_a_realizar consultar_notificacoes',
      metadata: {
        zeta: 'last',
        alpha: 'first: "quoted"',
      },
      zExtra: true,
      aExtra: 42,
    };

    const rendered = renderSkillMarkdown(frontmatter, '# Título\r\n\r\nConteúdo com ação.\r\n\r\n');

    expect(rendered).toBe(
      [
        '---',
        'name: "fiainvest-rotina-diaria"',
        'description: "Rotina diária: \\"ações\\", opções & notificações\\ncom acentuação."',
        'license: "Proprietary"',
        'compatibility: "MCP Gateway 2026-07-28"',
        'allowed-tools: "obter_acoes_a_realizar consultar_notificacoes"',
        'metadata:',
        '  "alpha": "first: \\"quoted\\""',
        '  "zeta": "last"',
        'aExtra: 42',
        'zExtra: true',
        '---',
        '',
        '# Título',
        '',
        'Conteúdo com ação.',
        '',
      ].join('\n'),
    );

    expect(() =>
      renderSkillMarkdown(
        {
          name: 'valid-skill',
          description: 'Valid description',
          'bad key!': 'nope',
        },
        'Body',
      ),
    ).toThrow(TypeError);
  });

  it('computes SHA-256 digests and creates digest-pinned SkillDefinition with UTF-8 byte sizes', async () => {
    const multiByteText = 'Análise de opções: ação PETR4 — delta 20–60 🚀';
    const expectedDigest = nodeSha256Digest(multiByteText);
    const actualDigest = await computeSha256Digest(multiByteText);

    expect(actualDigest).toBe(expectedDigest);
    expect(SKILL_DIGEST_REGEX.test(actualDigest)).toBe(true);

    const cacheScope: SkillCacheScope = 'public';
    const input: CreateStaticSkillInput = {
      name: 'fiainvest-teste',
      description: 'Descrição com acentuação: ç, ã, é e "aspas".',
      body: '# Instruções\r\nUse ação correta.',
      license: 'MIT',
      compatibility: 'MCP 2026-07-28',
      allowedTools: ['consultar_notificacoes', 'obter_acoes_a_realizar'],
      metadata: { locale: 'pt-BR', domain: 'fiainvest' },
      extraFrontmatter: { version: '1.0.0', deterministic: true },
      supportingFiles: [
        {
          path: 'references/guia.md',
          mimeType: 'text/markdown',
          text: multiByteText,
        },
      ],
      cacheScope,
      _meta: { vendor: 'mcphub' },
    };

    const definition: SkillDefinition = await createStaticSkillDefinition(input);
    expect(definition.name).toBe('fiainvest-teste');
    expect(definition.uri).toBe('skill://fiainvest-teste/SKILL.md');
    expect(definition.cacheScope).toBe('public');
    expect(definition._meta).toEqual({ vendor: 'mcphub' });
    expect(definition.frontmatter['allowed-tools']).toBe(
      'consultar_notificacoes obter_acoes_a_realizar',
    );
    expect(definition.frontmatter.version).toBe('1.0.0');
    expect(definition.frontmatter.deterministic).toBe(true);

    const skillMdFile: SkillFileDefinition = definition.files.find((f) => f.path === 'SKILL.md')!;
    expect(skillMdFile).toBeDefined();
    expect(skillMdFile.mimeType).toBe('text/markdown');
    expect(skillMdFile.text).toBe(renderSkillMarkdown(definition.frontmatter, input.body));
    expect(skillMdFile.size).toBe(new TextEncoder().encode(skillMdFile.text).byteLength);
    expect(skillMdFile.size).toBeGreaterThan(skillMdFile.text.length);
    expect(skillMdFile.digest).toBe(nodeSha256Digest(skillMdFile.text));

    const refFile = definition.files.find((f) => f.path === 'references/guia.md')!;
    expect(refFile).toBeDefined();
    expect(refFile.size).toBe(new TextEncoder().encode(multiByteText).byteLength);
    expect(refFile.size).toBeGreaterThan(multiByteText.length);
    expect(refFile.digest).toBe(expectedDigest);
  });

  it('rejects invalid inputs in createStaticSkillDefinition', async () => {
    await expect(
      createStaticSkillDefinition({
        name: 'valid-skill',
        description: '   ',
        body: 'Body',
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      createStaticSkillDefinition({
        name: 'valid-skill',
        description: 'x'.repeat(SKILL_DESCRIPTION_MAX_LENGTH + 1),
        body: 'Body',
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      createStaticSkillDefinition({
        name: 'valid-skill',
        description: 'Valid',
        compatibility: '   ',
        body: 'Body',
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      createStaticSkillDefinition({
        name: 'valid-skill',
        description: 'Valid',
        compatibility: 'x'.repeat(SKILL_COMPATIBILITY_MAX_LENGTH + 1),
        body: 'Body',
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      createStaticSkillDefinition({
        name: 'valid-skill',
        description: 'Valid',
        extraFrontmatter: { 'bad key': 'value' },
        body: 'Body',
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      createStaticSkillDefinition({
        name: 'valid-skill',
        description: 'Valid',
        body: 'Body',
        supportingFiles: [
          { path: 'references/a.md', mimeType: 'text/markdown', text: 'A' },
          { path: 'references/a.md', mimeType: 'text/markdown', text: 'B' },
        ],
      }),
    ).rejects.toThrow(TypeError);

    await expect(
      createStaticSkillDefinition({
        name: 'valid-skill',
        description: 'Valid',
        body: 'Body',
        supportingFiles: [{ path: 'SKILL.md', mimeType: 'text/markdown', text: 'Collision' }],
      }),
    ).rejects.toThrow(TypeError);
  });

  it('validates and sorts SkillEntry resources deterministically in buildSkillEntry', async () => {
    const def = await createStaticSkillDefinition({
      name: 'sorted-skill',
      description: 'Skill with multiple supporting files.',
      body: '# Body',
      supportingFiles: [
        { path: 'references/z-last.md', mimeType: 'text/markdown', text: 'Z' },
        { path: 'references/a-first.md', mimeType: 'text/markdown', text: 'A' },
      ],
      _meta: { tier: 'static' },
    });

    const entry: SkillEntry = buildSkillEntry(def);
    expect(entry.uri).toBe('skill://sorted-skill/SKILL.md');
    expect(entry._meta).toEqual({ tier: 'static' });
    const resourceUris = entry.resources.map((r: SkillResourceManifest) => r.uri);
    expect(resourceUris).toEqual([
      'skill://sorted-skill/SKILL.md',
      'skill://sorted-skill/references/a-first.md',
      'skill://sorted-skill/references/z-last.md',
    ]);

    expect(() =>
      buildSkillEntry({
        ...def,
        uri: 'skill://wrong-name/SKILL.md',
      }),
    ).toThrow(TypeError);

    expect(() =>
      buildSkillEntry({
        ...def,
        frontmatter: { ...def.frontmatter, name: 'mismatch' },
      }),
    ).toThrow(TypeError);

    expect(() =>
      buildSkillEntry({
        ...def,
        files: def.files.filter((f) => f.path !== 'SKILL.md'),
      }),
    ).toThrow(TypeError);

    expect(() =>
      buildSkillEntry({
        ...def,
        files: def.files.map((f) => (f.path === 'SKILL.md' ? { ...f, digest: 'md5:1234' } : f)),
      }),
    ).toThrow(TypeError);

    const reversedEntry = buildSkillEntry({
      ...def,
      files: [...def.files].reverse(),
    });
    expect(reversedEntry.resources.map((r: SkillResourceManifest) => r.uri)).toEqual([
      'skill://sorted-skill/SKILL.md',
      'skill://sorted-skill/references/a-first.md',
      'skill://sorted-skill/references/z-last.md',
    ]);

    expect(() =>
      buildSkillEntry({
        ...def,
        files: [...def.files, def.files[0]!],
      }),
    ).toThrow(TypeError);

    expect(() =>
      buildSkillEntry({
        ...def,
        files: def.files.map((f) => (f.path === 'SKILL.md' ? { ...f, size: -1 } : f)),
      }),
    ).toThrow(TypeError);
  });

  it('enforces pure Web-Standards portability in contracts/skills.ts and skills/skill-helpers.ts', () => {
    for (const filePath of [CORE_CONTRACTS_SKILLS_PATH, CORE_SKILL_HELPERS_PATH]) {
      const source = readFileSync(filePath, 'utf8');
      expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
      expect(source).not.toMatch(/\bprocess\.env\b/);
      expect(source).not.toMatch(/\bBuffer\b/);
      expect(source).not.toMatch(/v8\s+ignore/);
    }
  });
});
