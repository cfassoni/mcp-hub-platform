import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const workflowPath = resolve(process.cwd(), '.github/workflows/ci.yml');
const titleWorkflowPath = resolve(process.cwd(), '.github/workflows/pr-title-check.yml');

const actionRefs = (content: string): string[] =>
  [...content.matchAll(/uses:\s*(\S+)/g)].map((match) => match[1]);

describe('GitHub Actions CI workflow', () => {
  it('exists at .github/workflows/ci.yml', () => {
    expect(existsSync(workflowPath)).toBe(true);
  });

  it('triggers on pull_request and push to main and preview with least-privilege permissions', () => {
    const content = readFileSync(workflowPath, 'utf8');

    expect(content).toContain('pull_request:');
    expect(content).toContain('push:');
    expect(content.match(/branches: \[main, preview\]/g)).toHaveLength(2);
    expect(content).toContain('contents: read');
  });

  it('runs build, quality gate, and dependency audit on Node.js 26', () => {
    const content = readFileSync(workflowPath, 'utf8');

    expect(content).toContain("node-version: '26'");
    expect(content).toContain('npm ci');
    expect(content).toContain('npm run build');
    expect(content).toContain('npm run gate');
    expect(content).toContain('npm audit --audit-level=high');
  });

  it('builds the Containerfile and smoke-tests /health on every pull request', () => {
    const content = readFileSync(workflowPath, 'utf8');

    expect(content).toContain('file: Containerfile');
    expect(content).toContain('push: false');
    expect(content).toContain('http://127.0.0.1:8787/health');
  });

  it('pins every action to a full commit SHA and sets job timeouts', () => {
    const content = readFileSync(workflowPath, 'utf8');
    const refs = actionRefs(content);

    expect(refs.length).toBeGreaterThan(0);
    for (const ref of refs) {
      expect(ref).toMatch(/@[0-9a-f]{40}$/);
    }
    expect(content.match(/timeout-minutes:/g)).toHaveLength(2);
  });
});

describe('PR title workflow', () => {
  it('validates Conventional Commits titles in plain shell with no permissions', () => {
    expect(existsSync(titleWorkflowPath)).toBe(true);
    const content = readFileSync(titleWorkflowPath, 'utf8');

    expect(content).toContain('pull_request:');
    expect(content).toContain('permissions: {}');
    expect(content).toContain('feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert');
    expect(actionRefs(content)).toHaveLength(0);
  });
});
