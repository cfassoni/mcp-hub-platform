import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const rootDir = process.cwd();
const releaseWorkflowPath = resolve(rootDir, '.github/workflows/release.yml');
const releaseConfigPath = resolve(rootDir, 'release-please-config.json');
const releaseManifestPath = resolve(rootDir, '.release-please-manifest.json');
const previewConfigPath = resolve(rootDir, 'release-please-config.preview.json');
const previewManifestPath = resolve(rootDir, '.release-please-manifest.preview.json');

interface ExtraFileEntry {
  readonly type: string;
  readonly path: string;
  readonly jsonpath: string;
}

interface ReleasePleaseConfig {
  readonly 'release-type'?: string;
  readonly packages?: Record<
    string,
    {
      readonly 'package-name'?: string;
      readonly 'include-component-in-tag'?: boolean;
      readonly 'extra-files'?: readonly ExtraFileEntry[];
    }
  >;
}

describe('Release & Docker automation contracts', () => {
  it('defines release-please-config.json syncing root and all workspace package versions', () => {
    expect(existsSync(releaseConfigPath)).toBe(true);
    expect(existsSync(releaseManifestPath)).toBe(true);

    const config = JSON.parse(readFileSync(releaseConfigPath, 'utf8')) as ReleasePleaseConfig;
    const manifest = JSON.parse(readFileSync(releaseManifestPath, 'utf8')) as Record<
      string,
      string
    >;
    const rootPkg = JSON.parse(readFileSync(resolve(rootDir, 'package.json'), 'utf8')) as {
      version: string;
      workspaces: string[];
    };

    const previewManifest = JSON.parse(readFileSync(previewManifestPath, 'utf8')) as Record<
      string,
      string
    >;
    // Between an rc release on preview and the next final release, package
    // versions follow the preview manifest instead of the main one.
    expect([manifest['.'], previewManifest['.']]).toContain(rootPkg.version);
    expect(config['release-type']).toBe('node');
    const rootEntry = config.packages?.['.'];
    expect(rootEntry).toBeDefined();
    expect(rootEntry?.['package-name']).toBe('mcp-hub-platform');
    expect(rootEntry?.['include-component-in-tag']).toBe(false);

    const extraPaths = new Set((rootEntry?.['extra-files'] ?? []).map((entry) => entry.path));
    const expectedWorkspacePackages = [
      'apps/hub-web/package.json',
      'apps/mcp-gateway/package.json',
      'packages/mcp-core/package.json',
      'packages/storage-sqlite/package.json',
      'plugins/fiainvest/package.json',
    ];

    for (const pkgPath of expectedWorkspacePackages) {
      expect(extraPaths.has(pkgPath)).toBe(true);
      const wsPkg = JSON.parse(readFileSync(resolve(rootDir, pkgPath), 'utf8')) as {
        version: string;
        dependencies?: Record<string, string>;
      };
      expect(wsPkg.version).toBe(rootPkg.version);

      for (const [depName, depVersion] of Object.entries(wsPkg.dependencies ?? {})) {
        if (depName.startsWith('@mcphub/')) {
          expect(depVersion).toBe('*');
        }
      }
    }

    expect(extraPaths.has('package-lock.json')).toBe(true);
  });

  it('defines .github/workflows/release.yml with release-please and multi-arch GHCR Docker build', () => {
    expect(existsSync(releaseWorkflowPath)).toBe(true);
    const content = readFileSync(releaseWorkflowPath, 'utf8');

    expect(content).toContain('push:');
    expect(content).toContain('branches: [main, preview]');
    expect(content).toContain('workflow_dispatch:');

    expect(content).toMatch(/googleapis\/release-please-action@[0-9a-f]{40} # v\d/);
    expect(content).toContain('contents: write');
    expect(content).toContain('pull-requests: write');

    expect(content).toContain('packages: write');
    expect(content).toContain('ghcr.io');
    expect(content).toMatch(/docker\/setup-qemu-action@[0-9a-f]{40} # v\d/);
    expect(content).toMatch(/docker\/setup-buildx-action@[0-9a-f]{40} # v\d/);
    expect(content).toMatch(/docker\/login-action@[0-9a-f]{40} # v\d/);
    expect(content).toMatch(/docker\/metadata-action@[0-9a-f]{40} # v\d/);
    expect(content).toMatch(/docker\/build-push-action@[0-9a-f]{40} # v\d/);
    expect(content).toContain('platforms: linux/amd64,linux/arm64');
    expect(content).toContain('file: Containerfile');
  });

  it('cuts rc.N pre-releases from preview with the same version files as main', () => {
    expect(existsSync(previewConfigPath)).toBe(true);
    expect(existsSync(previewManifestPath)).toBe(true);

    const main = JSON.parse(readFileSync(releaseConfigPath, 'utf8')) as ReleasePleaseConfig;
    const preview = JSON.parse(readFileSync(previewConfigPath, 'utf8')) as ReleasePleaseConfig & {
      readonly versioning?: string;
      readonly prerelease?: boolean;
      readonly 'prerelease-type'?: string;
    };

    expect(preview.versioning).toBe('prerelease');
    expect(preview.prerelease).toBe(true);
    expect(preview['prerelease-type']).toBe('rc.1');
    expect(preview.packages?.['.']?.['extra-files']).toEqual(main.packages?.['.']?.['extra-files']);
  });

  it('selects config per branch and never moves latest from preview', () => {
    const content = readFileSync(releaseWorkflowPath, 'utf8');

    expect(content).toContain('target-branch: ${{ github.ref_name }}');
    expect(content).toContain("'release-please-config.preview.json'");
    expect(content).toContain("'.release-please-manifest.preview.json'");
    expect(content).toContain(
      "type=raw,value=latest,enable=${{ needs.release-please.outputs.release_created == 'true' && github.ref_name == 'main' }}",
    );
    expect(content).toContain(
      "type=raw,value=preview,enable=${{ needs.release-please.outputs.release_created == 'true' && github.ref_name == 'preview' }}",
    );
  });

  it('pins every action in release.yml to a full commit SHA', () => {
    const content = readFileSync(releaseWorkflowPath, 'utf8');
    const uses = [...content.matchAll(/uses:\s*(\S+)/g)].map((match) => match[1]);

    expect(uses.length).toBeGreaterThan(0);
    for (const ref of uses) {
      expect(ref).toMatch(/@[0-9a-f]{40}$/);
    }
  });
});
