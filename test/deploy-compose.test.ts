import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const rootDir = process.cwd();
const prodComposePath = resolve(rootDir, 'docker-compose.prod.yaml');
const readmePath = resolve(rootDir, 'README.md');
const purgeServicePath = resolve(rootDir, 'deploy/mcphub-purge.service');

describe('Production compose from published GHCR image', () => {
  it('runs the published image pinned to a required MCPHUB_VERSION without a local build', () => {
    expect(existsSync(prodComposePath)).toBe(true);
    const content = readFileSync(prodComposePath, 'utf8');

    expect(content).toMatch(
      /^\s+image: ghcr\.io\/cfassoni\/mcp-hub-platform:\$\{MCPHUB_VERSION:\?[^}]+\}\s*$/m,
    );
    expect(content).not.toMatch(/^\s+build:/m);
    expect(content).not.toContain(':latest');
    expect(content).toMatch(/^\s+pull_policy: missing\s*$/m);
  });

  it('keeps runtime wiring identical to docker-compose.yaml so data and the purge timer carry over', () => {
    const content = readFileSync(prodComposePath, 'utf8');
    const purgeService = readFileSync(purgeServicePath, 'utf8');

    expect(content).toMatch(/^\s+container_name: mcphub-local\s*$/m);
    expect(purgeService).toContain('exec mcphub-local ');
    expect(content).toMatch(/^\s+env_file:\n\s+- \.env\s*$/m);
    expect(content).toContain("- '8787:8787'");
    expect(content).toContain('- mcphub-data:/data');
    expect(content).toMatch(/^volumes:\n\s+mcphub-data:\n\s+external: true\s*$/m);
    expect(content).toMatch(/^\s+restart: unless-stopped\s*$/m);
    expect(content).toContain("max-size: '10m'");
    expect(content).toContain("max-file: '3'");
  });

  it('documents setup, deploy, upgrade, and rollback in the root README', () => {
    expect(existsSync(readmePath)).toBe(true);
    const readme = readFileSync(readmePath, 'utf8');

    expect(readme).toContain('docker volume create mcphub-data');
    expect(readme).toContain('cp .env.example .env');
    expect(readme).toContain('docker compose -f docker-compose.prod.yaml up -d');
    expect(readme).toContain('MCPHUB_VERSION=');
    expect(readme).toContain('docker login ghcr.io');
    expect(readme).toMatch(/## Upgrade/);
    expect(readme).toMatch(/## Roll back/);
    expect(readme).toContain('deploy/mcphub-purge.timer');
  });
});
