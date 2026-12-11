/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { buildSkillEntry, computeSha256Digest, type PluginExecutionContext } from '@mcphub/core';
import { describe, expect, it, vi } from 'vitest';
import {
  FIAINVEST_SKILL_NAMES,
  FIAINVEST_TOOL_NAMES,
  createFiaInvestPlugin,
  createFiaInvestSkills,
  type FiaInvestFetchFn,
  type FiaInvestSkillName,
} from '../src/index.js';

const FIAINVEST_SKILLS_SRC_PATH = fileURLToPath(new URL('../src/skills.ts', import.meta.url));

describe('FIA Invest SEP-2640 pt-BR Skills Catalog', () => {
  it('exposes the 3 curated FIAINVEST_SKILL_NAMES in canonical order', () => {
    const expected: readonly FiaInvestSkillName[] = [
      'fiainvest-rotina-diaria',
      'fiainvest-analise-vencimento',
      'fiainvest-alocacao-e-ranking',
    ];
    expect(FIAINVEST_SKILL_NAMES).toEqual(expected);
  });

  it('builds 3 digest-pinned public skills with valid allowed-tools and UTF-8 byte sizes', async () => {
    const skills = await createFiaInvestSkills();
    expect(skills).toHaveLength(3);
    expect(skills.map((s) => s.name)).toEqual([...FIAINVEST_SKILL_NAMES]);

    const allowedToolSet = new Set<string>(FIAINVEST_TOOL_NAMES);

    for (const skill of skills) {
      expect(skill.cacheScope).toBe('public');
      const entry = buildSkillEntry(skill);
      expect(entry.uri).toBe(`skill://${skill.name}/SKILL.md`);

      const allowedToolsRaw = skill.frontmatter['allowed-tools'];
      expect(typeof allowedToolsRaw).toBe('string');
      const toolList = allowedToolsRaw!.trim().split(/\s+/);
      expect(toolList.length).toBeGreaterThan(0);
      for (const toolName of toolList) {
        expect(allowedToolSet.has(toolName)).toBe(true);
      }

      for (const file of skill.files) {
        const expectedSize = new TextEncoder().encode(file.text).byteLength;
        const expectedDigest = await computeSha256Digest(file.text);
        expect(file.size).toBe(expectedSize);
        expect(file.digest).toBe(expectedDigest);
      }
    }

    const rotina = skills.find((s) => s.name === 'fiainvest-rotina-diaria')!;
    expect(rotina.files.map((f) => f.path)).toEqual(['SKILL.md', 'references/mapa-ferramentas.md']);

    const vencimento = skills.find((s) => s.name === 'fiainvest-analise-vencimento')!;
    expect(vencimento.files.map((f) => f.path)).toEqual([
      'SKILL.md',
      'references/regras-opcoes-b3.md',
    ]);

    const alocacao = skills.find((s) => s.name === 'fiainvest-alocacao-e-ranking')!;
    expect(alocacao.files.map((f) => f.path)).toEqual(['SKILL.md']);
  });

  it('wires registerSkills on createFiaInvestPlugin without requiring upstream credentials or HTTP calls', async () => {
    const fetchSpy = vi.fn<FiaInvestFetchFn>(() => {
      throw new Error('registerSkills must not call upstream HTTP');
    });
    const plugin = createFiaInvestPlugin({ fetchFn: fetchSpy });
    expect(typeof plugin.registerSkills).toBe('function');

    const ctx: PluginExecutionContext = {
      userId: 'user-no-creds',
      pluginSlug: 'fiainvest',
      credentials: null,
      updateCredentials: async () => {},
    };

    const skills = await plugin.registerSkills!(ctx);
    expect(skills.map((s) => s.name)).toEqual([...FIAINVEST_SKILL_NAMES]);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('encodes authentic FIA Invest upstream contract rules and zero ghost parameters', async () => {
    const skills = await createFiaInvestSkills();
    const allText = skills.flatMap((s) => s.files.map((f) => f.text)).join('\n');

    expect(allText).toContain('lower_delta');
    expect(allText).toContain('upper_delta');
    expect(allText).toContain('is_applied');
    expect(allText).not.toContain('delta_min');
    expect(allText).not.toContain('delta_max');

    const vencimentoText = skills
      .find((s) => s.name === 'fiainvest-analise-vencimento')!
      .files.map((f) => f.text)
      .join('\n');
    expect(vencimentoText).toMatch(/0\s*[–-]\s*100|0 a 100/);
    expect(vencimentoText).toContain('expiration_date');

    const rotinaText = skills
      .find((s) => s.name === 'fiainvest-rotina-diaria')!
      .files.map((f) => f.text)
      .join('\n');
    expect(rotinaText).toContain('nome_carteira');
    expect(rotinaText).toMatch(/arredond/i);
  });

  it('enforces pure Web-Standards portability in plugins/fiainvest/src/skills.ts', () => {
    const source = readFileSync(FIAINVEST_SKILLS_SRC_PATH, 'utf8');
    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8\s+ignore/);
  });
});
