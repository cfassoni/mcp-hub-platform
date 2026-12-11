/** Cache visibility scope aligned with MCP `2026-07-28` `CacheableResult`. */
export type SkillCacheScope = 'public' | 'private';

/** Parsed/structured YAML frontmatter conforming to the Agent Skills `SKILL.md` specification. */
export interface SkillFrontmatter {
  readonly name: string;
  readonly description: string;
  readonly license?: string;
  readonly compatibility?: string;
  readonly 'allowed-tools'?: string;
  readonly metadata?: Readonly<Record<string, string>>;
  readonly [key: string]: unknown;
}

/** Static file manifest entry surfaced inside `SkillEntry.resources` per SEP-2640. */
export interface SkillResourceManifest {
  readonly uri: string;
  readonly digest: string;
  readonly size: number;
}

/** Canonical SEP-2640 skill descriptor returned by `skills/list` and `skills/get`. */
export interface SkillEntry {
  readonly uri: string;
  readonly frontmatter: SkillFrontmatter;
  readonly resources: readonly SkillResourceManifest[];
  readonly _meta?: Readonly<Record<string, unknown>>;
}

/** Complete UTF-8 file definition retained inside a plugin's static skill catalog. */
export interface SkillFileDefinition {
  readonly path: string;
  readonly mimeType: string;
  readonly text: string;
  readonly size: number;
  readonly digest: string;
}

/** Plugin-internal skill definition returned by `IMcpPlugin.registerSkills`. */
export interface SkillDefinition {
  readonly uri: string;
  readonly name: string;
  readonly frontmatter: SkillFrontmatter;
  readonly files: readonly SkillFileDefinition[];
  readonly cacheScope?: SkillCacheScope;
  readonly _meta?: Readonly<Record<string, unknown>>;
}

/** Input descriptor accepted by `createStaticSkillDefinition` to build a digest-pinned skill. */
export interface CreateStaticSkillInput {
  readonly name: string;
  readonly description: string;
  readonly body: string;
  readonly license?: string;
  readonly compatibility?: string;
  readonly allowedTools?: readonly string[];
  readonly metadata?: Readonly<Record<string, string>>;
  readonly extraFrontmatter?: Readonly<Record<string, string | boolean | number>>;
  readonly supportingFiles?: ReadonlyArray<{
    readonly path: string;
    readonly mimeType: string;
    readonly text: string;
  }>;
  readonly cacheScope?: SkillCacheScope;
  readonly _meta?: Readonly<Record<string, unknown>>;
}
