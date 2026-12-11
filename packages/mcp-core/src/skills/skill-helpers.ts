import type {
  CreateStaticSkillInput,
  SkillDefinition,
  SkillEntry,
  SkillFileDefinition,
  SkillFrontmatter,
  SkillResourceManifest,
} from '../contracts/skills.js';

/** Canonical SEP-2640 extension identifier advertised in `capabilities.extensions`. */
export const MCP_SKILLS_EXTENSION_ID = 'io.modelcontextprotocol/skills' as const;

/** Canonical URI scheme for SEP-2640 skill manifests and files. */
export const SKILL_URI_SCHEME = 'skill://' as const;

/** Mandatory entry filename for every Agent Skill. */
export const SKILL_ENTRY_FILENAME = 'SKILL.md' as const;

/** Maximum character length of a skill name per `agentskills.io`. */
export const SKILL_NAME_MAX_LENGTH = 64;

/** 1–64 lowercase ASCII alphanumeric characters with single internal hyphens only. */
export const SKILL_NAME_REGEX = /^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,63}$/;

/** Maximum trimmed character length of `frontmatter.description`. */
export const SKILL_DESCRIPTION_MAX_LENGTH = 1024;

/** Maximum trimmed character length of optional `frontmatter.compatibility`. */
export const SKILL_COMPATIBILITY_MAX_LENGTH = 500;

/** Canonical digest format (`sha256:` followed by 64 lowercase hex digits). */
export const SKILL_DIGEST_REGEX = /^sha256:[0-9a-f]{64}$/;

/** Default `CacheableResult.ttlMs` (5 minutes) for `skills/list` and `skills/get`. */
export const DEFAULT_SKILLS_CACHE_TTL_MS = 300_000;

const PATH_SEGMENT_REGEX = /^[a-zA-Z0-9._-]+$/;
const FRONTMATTER_KEY_REGEX = /^[a-zA-Z0-9_-]+$/;
const STANDARD_FRONTMATTER_KEYS = new Set([
  'name',
  'description',
  'license',
  'compatibility',
  'allowed-tools',
  'metadata',
]);

const textEncoder = new TextEncoder();

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function assertValidDescription(description: string): string {
  const trimmed = description.trim();
  if (trimmed.length === 0 || trimmed.length > SKILL_DESCRIPTION_MAX_LENGTH) {
    throw new TypeError(
      `Invalid skill description: trimmed length must be 1..${String(SKILL_DESCRIPTION_MAX_LENGTH)}`,
    );
  }
  return trimmed;
}

function assertValidCompatibility(compatibility: string): string {
  const trimmed = compatibility.trim();
  if (trimmed.length === 0 || trimmed.length > SKILL_COMPATIBILITY_MAX_LENGTH) {
    throw new TypeError(
      `Invalid skill compatibility: trimmed length must be 1..${String(SKILL_COMPATIBILITY_MAX_LENGTH)}`,
    );
  }
  return trimmed;
}

function assertValidFrontmatterKey(key: string): void {
  if (!FRONTMATTER_KEY_REGEX.test(key)) {
    throw new TypeError(`Invalid frontmatter key: "${key}"`);
  }
}

/** Returns `true` when `value` conforms to the Agent Skills slug format. */
export function isValidSkillName(value: string): boolean {
  return SKILL_NAME_REGEX.test(value);
}

/** Asserts `value` is a valid skill name, throwing `TypeError` otherwise. */
export function assertValidSkillName(value: string): string {
  if (!isValidSkillName(value)) {
    throw new TypeError(
      `Invalid skill name "${value}": must match ${SKILL_NAME_REGEX.source} (1..${String(SKILL_NAME_MAX_LENGTH)} chars)`,
    );
  }
  return value;
}

/** Returns `true` when `path` is a safe POSIX relative path inside a skill bundle. */
export function isValidSkillRelativePath(path: string): boolean {
  if (path.length === 0) {
    return false;
  }
  const segments = path.split('/');
  return segments.every(
    (segment) => PATH_SEGMENT_REGEX.test(segment) && segment !== '.' && segment !== '..',
  );
}

/** Asserts `path` is a safe skill relative path, throwing `TypeError` otherwise. */
export function assertValidSkillRelativePath(path: string): string {
  if (!isValidSkillRelativePath(path)) {
    throw new TypeError(`Invalid skill relative path: "${path}"`);
  }
  return path;
}

/** Builds a canonical `skill://<skillName>/<relativePath>` URI. */
export function buildSkillUri(
  skillName: string,
  relativePath: string = SKILL_ENTRY_FILENAME,
): string {
  assertValidSkillName(skillName);
  assertValidSkillRelativePath(relativePath);
  return `${SKILL_URI_SCHEME}${skillName}/${relativePath}`;
}

/** Renders deterministic YAML 1.2 frontmatter and normalized LF markdown body. */
export function renderSkillMarkdown(frontmatter: SkillFrontmatter, body: string): string {
  assertValidSkillName(frontmatter.name);
  const description = assertValidDescription(frontmatter.description);
  const compatibility =
    frontmatter.compatibility !== undefined
      ? assertValidCompatibility(frontmatter.compatibility)
      : undefined;

  const lines: string[] = [
    '---',
    `name: ${JSON.stringify(frontmatter.name)}`,
    `description: ${JSON.stringify(description)}`,
  ];

  if (frontmatter.license !== undefined) {
    lines.push(`license: ${JSON.stringify(frontmatter.license)}`);
  }
  if (compatibility !== undefined) {
    lines.push(`compatibility: ${JSON.stringify(compatibility)}`);
  }
  const allowedTools = frontmatter['allowed-tools'];
  if (allowedTools !== undefined && allowedTools.length > 0) {
    lines.push(`allowed-tools: ${JSON.stringify(allowedTools)}`);
  }
  if (frontmatter.metadata !== undefined) {
    const metadataKeys = Object.keys(frontmatter.metadata).sort(compareCodeUnits);
    if (metadataKeys.length > 0) {
      lines.push('metadata:');
      for (const key of metadataKeys) {
        lines.push(`  ${JSON.stringify(key)}: ${JSON.stringify(frontmatter.metadata[key])}`);
      }
    }
  }

  const extraKeys = Object.keys(frontmatter)
    .filter((key) => !STANDARD_FRONTMATTER_KEYS.has(key) && frontmatter[key] !== undefined)
    .sort(compareCodeUnits);
  for (const key of extraKeys) {
    assertValidFrontmatterKey(key);
    lines.push(`${key}: ${JSON.stringify(frontmatter[key])}`);
  }

  lines.push('---');
  const normalizedBody = `${body.replace(/\r\n/g, '\n').trimEnd()}\n`;
  return `${lines.join('\n')}\n\n${normalizedBody}`;
}

/** Computes a lowercase `sha256:<hex>` digest of the UTF-8 representation of `text`. */
export async function computeSha256Digest(text: string): Promise<string> {
  const bytes = textEncoder.encode(text);
  const digestBuffer = await crypto.subtle.digest('SHA-256', bytes);
  const digestBytes = new Uint8Array(digestBuffer);
  let hex = '';
  for (const byte of digestBytes) {
    hex += byte.toString(16).padStart(2, '0');
  }
  return `sha256:${hex}`;
}

/** Validates a `SkillDefinition` and produces its canonical `SkillEntry` manifest. */
export function buildSkillEntry(skill: SkillDefinition): SkillEntry {
  assertValidSkillName(skill.name);
  const entryUri = buildSkillUri(skill.name, SKILL_ENTRY_FILENAME);
  if (skill.uri !== entryUri) {
    throw new TypeError(`Skill URI "${skill.uri}" does not match expected "${entryUri}"`);
  }
  if (skill.frontmatter.name !== skill.name) {
    throw new TypeError(
      `Skill frontmatter name "${skill.frontmatter.name}" does not match "${skill.name}"`,
    );
  }
  assertValidDescription(skill.frontmatter.description);
  if (skill.frontmatter.compatibility !== undefined) {
    assertValidCompatibility(skill.frontmatter.compatibility);
  }

  const seenPaths = new Set<string>();
  let hasEntryFile = false;
  const resources: SkillResourceManifest[] = [];

  for (const file of skill.files) {
    assertValidSkillRelativePath(file.path);
    if (seenPaths.has(file.path)) {
      throw new TypeError(`Duplicate skill file path: "${file.path}"`);
    }
    seenPaths.add(file.path);
    if (file.path === SKILL_ENTRY_FILENAME) {
      hasEntryFile = true;
    }
    if (!Number.isSafeInteger(file.size) || file.size < 0) {
      throw new TypeError(`Invalid skill file size for "${file.path}": ${String(file.size)}`);
    }
    if (!SKILL_DIGEST_REGEX.test(file.digest)) {
      throw new TypeError(`Invalid skill file digest for "${file.path}": "${file.digest}"`);
    }
    resources.push({
      uri: buildSkillUri(skill.name, file.path),
      digest: file.digest,
      size: file.size,
    });
  }

  if (!hasEntryFile) {
    throw new TypeError(`Skill "${skill.name}" is missing mandatory ${SKILL_ENTRY_FILENAME}`);
  }

  resources.sort((a, b) => {
    if (a.uri === entryUri) {
      return -1;
    }
    if (b.uri === entryUri) {
      return 1;
    }
    return compareCodeUnits(a.uri, b.uri);
  });

  return {
    uri: skill.uri,
    frontmatter: skill.frontmatter,
    resources,
    ...(skill._meta !== undefined ? { _meta: skill._meta } : {}),
  };
}

/** Builds a digest-pinned static `SkillDefinition` from curated markdown and supporting files. */
export async function createStaticSkillDefinition(
  input: CreateStaticSkillInput,
): Promise<SkillDefinition> {
  assertValidSkillName(input.name);
  const description = assertValidDescription(input.description);
  const compatibility =
    input.compatibility !== undefined ? assertValidCompatibility(input.compatibility) : undefined;

  if (input.extraFrontmatter !== undefined) {
    for (const key of Object.keys(input.extraFrontmatter)) {
      assertValidFrontmatterKey(key);
    }
  }

  const frontmatter: SkillFrontmatter = {
    ...(input.extraFrontmatter ?? {}),
    name: input.name,
    description,
    ...(input.license !== undefined ? { license: input.license } : {}),
    ...(compatibility !== undefined ? { compatibility } : {}),
    ...(input.allowedTools !== undefined && input.allowedTools.length > 0
      ? { 'allowed-tools': input.allowedTools.join(' ') }
      : {}),
    ...(input.metadata !== undefined ? { metadata: input.metadata } : {}),
  };

  const skillMdText = renderSkillMarkdown(frontmatter, input.body);
  const skillMdBytes = textEncoder.encode(skillMdText);
  const files: SkillFileDefinition[] = [
    {
      path: SKILL_ENTRY_FILENAME,
      mimeType: 'text/markdown',
      text: skillMdText,
      size: skillMdBytes.byteLength,
      digest: await computeSha256Digest(skillMdText),
    },
  ];

  const seenPaths = new Set<string>([SKILL_ENTRY_FILENAME]);
  for (const supporting of input.supportingFiles ?? []) {
    assertValidSkillRelativePath(supporting.path);
    if (seenPaths.has(supporting.path)) {
      throw new TypeError(`Duplicate or reserved skill file path: "${supporting.path}"`);
    }
    seenPaths.add(supporting.path);
    const bytes = textEncoder.encode(supporting.text);
    files.push({
      path: supporting.path,
      mimeType: supporting.mimeType,
      text: supporting.text,
      size: bytes.byteLength,
      digest: await computeSha256Digest(supporting.text),
    });
  }

  return {
    uri: buildSkillUri(input.name, SKILL_ENTRY_FILENAME),
    name: input.name,
    frontmatter,
    files,
    ...(input.cacheScope !== undefined ? { cacheScope: input.cacheScope } : {}),
    ...(input._meta !== undefined ? { _meta: input._meta } : {}),
  };
}
