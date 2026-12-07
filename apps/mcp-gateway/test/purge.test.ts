/// <reference types="node" />
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import type { IStorageDriver } from '@mcphub/core';
import { createSqliteStorageDriver } from '@mcphub/storage-sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { computeInactivityCutoffIso, executeInactivityPurge } from '../src/purge.js';
import { parsePurgeWorkerConfig, runInactivityPurgeWorker } from '../src/purge-worker.js';

const REPO_ROOT = resolve(import.meta.dirname, '../../..');

describe('TSK-06.1 60-Day Inactivity Purge Worker', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('computeInactivityCutoffIso', () => {
    it('subtracts 60 days in UTC by default', () => {
      const now = new Date('2026-12-07T18:00:00.000Z');
      expect(computeInactivityCutoffIso(now)).toBe('2026-10-08T18:00:00.000Z');
    });

    it('supports custom positive integer ttlDays', () => {
      const now = new Date('2026-12-07T00:00:00.000Z');
      expect(computeInactivityCutoffIso(now, 7)).toBe('2026-11-30T00:00:00.000Z');
    });

    it('rejects invalid Date or non-positive/non-integer ttlDays', () => {
      expect(() => computeInactivityCutoffIso(new Date('invalid'))).toThrow(RangeError);
      expect(() => computeInactivityCutoffIso(new Date('2026-12-07T00:00:00.000Z'), 0)).toThrow(
        RangeError,
      );
      expect(() => computeInactivityPurgeCutoffNegative()).not.toThrow();
    });

    function computeInactivityPurgeCutoffNegative(): void {
      expect(() => computeInactivityCutoffIso(new Date('2026-12-07T00:00:00.000Z'), -5)).toThrow(
        RangeError,
      );
      expect(() => computeInactivityCutoffIso(new Date('2026-12-07T00:00:00.000Z'), 1.5)).toThrow(
        RangeError,
      );
    }
  });

  describe('executeInactivityPurge', () => {
    it('delegates cutoffIso to storage.purgeInactiveUsers and returns purge summary', async () => {
      const purgeInactiveUsers = vi.fn().mockResolvedValue(3);
      const storage = { purgeInactiveUsers } as unknown as IStorageDriver;
      const now = new Date('2026-12-07T12:00:00.000Z');

      const result = await executeInactivityPurge({ storage, ttlDays: 60, now });

      expect(purgeInactiveUsers).toHaveBeenCalledWith('2026-10-08T12:00:00.000Z');
      expect(result).toEqual({
        deletedCount: 3,
        cutoffIso: '2026-10-08T12:00:00.000Z',
        ttlDays: 60,
        executedAtIso: '2026-12-07T12:00:00.000Z',
      });
    });

    it('uses default ttlDays (60) and current clock when omitted', async () => {
      const purgeInactiveUsers = vi.fn().mockResolvedValue(0);
      const storage = { purgeInactiveUsers } as unknown as IStorageDriver;

      const result = await executeInactivityPurge({ storage });

      expect(result.ttlDays).toBe(60);
      expect(result.deletedCount).toBe(0);
      expect(purgeInactiveUsers).toHaveBeenCalledTimes(1);
    });
  });

  describe('parsePurgeWorkerConfig', () => {
    it('requires SQLITE_PATH and defaults USER_INACTIVITY_TTL_DAYS to 60 without requiring OAuth/encryption env vars', () => {
      expect(parsePurgeWorkerConfig({ SQLITE_PATH: '/data/mcphub.sqlite' })).toEqual({
        sqlitePath: '/data/mcphub.sqlite',
        userInactivityTtlDays: 60,
      });

      expect(
        parsePurgeWorkerConfig({
          SQLITE_PATH: ' /tmp/test.sqlite ',
          USER_INACTIVITY_TTL_DAYS: '30',
        }),
      ).toEqual({
        sqlitePath: '/tmp/test.sqlite',
        userInactivityTtlDays: 30,
      });

      expect(() => parsePurgeWorkerConfig({})).toThrow(RangeError);
      expect(() => parsePurgeWorkerConfig({ SQLITE_PATH: '   ' })).toThrow(RangeError);
      expect(() =>
        parsePurgeWorkerConfig({ SQLITE_PATH: ':memory:', USER_INACTIVITY_TTL_DAYS: '0' }),
      ).toThrow(RangeError);
    });
  });

  describe('runInactivityPurgeWorker', () => {
    it('cascades deletion of inactive users and related records while preserving boundary and active users', async () => {
      const tempDir = mkdtempSync(join(tmpdir(), 'mcphub-purge-'));
      const dbPath = join(tempDir, 'purge.sqlite');
      const now = new Date('2026-12-07T12:00:00.000Z');
      const staleIso = '2026-10-08T11:59:59.999Z'; // 1ms before 60-day cutoff
      const boundaryIso = '2026-10-08T12:00:00.000Z'; // exact 60-day cutoff
      const activeIso = '2026-12-06T12:00:00.000Z'; // 1 day ago

      try {
        const seedDriver = createSqliteStorageDriver({ filename: dbPath });
        await seedDriver.migrate();

        await seedDriver.upsertUser({
          id: 'user-stale',
          email: 'stale@example.com',
          nowIso: staleIso,
        });
        await seedDriver.upsertUser({
          id: 'user-boundary',
          email: 'boundary@example.com',
          nowIso: boundaryIso,
        });
        await seedDriver.upsertUser({
          id: 'user-active',
          email: 'active@example.com',
          nowIso: activeIso,
        });

        for (const [userId, ts] of [
          ['user-stale', staleIso],
          ['user-boundary', boundaryIso],
          ['user-active', activeIso],
        ] as const) {
          await seedDriver.upsertUserCredential({
            userId,
            pluginSlug: 'fiainvest',
            encryptedPayload: { ciphertext: 'ct', iv: 'iv', authTag: 'tag' },
            nowIso: ts,
          });
        }

        await seedDriver.saveAuthCode({
          codeHash: 'code-stale',
          clientId: 'chatgpt-client',
          userId: 'user-stale',
          pluginSlug: 'fiainvest',
          redirectUri: 'https://chatgpt.com/aip/callback',
          codeChallenge: 'challenge',
          codeChallengeMethod: 'S256',
          scope: 'mcp:read',
          expiresAt: '2026-12-08T00:00:00.000Z',
          createdAt: staleIso,
        });
        await seedDriver.issueAccessToken({
          tokenHash: 'token-stale',
          userId: 'user-stale',
          clientId: 'chatgpt-client',
          pluginSlug: 'fiainvest',
          scope: 'mcp:read',
          expiresAt: '2026-12-08T00:00:00.000Z',
          createdAt: staleIso,
        });
        await seedDriver.createWebSession({
          cookieHash: 'session-stale',
          userId: 'user-stale',
          expiresAt: '2026-12-08T00:00:00.000Z',
          createdAt: staleIso,
        });
        await seedDriver.close();

        const infoSpy = vi.spyOn(console, 'info').mockImplementation(() => {});

        const result = await runInactivityPurgeWorker(
          {
            SQLITE_PATH: dbPath,
            USER_INACTIVITY_TTL_DAYS: '60',
          },
          { now },
        );

        expect(result).toEqual({
          deletedCount: 1,
          cutoffIso: boundaryIso,
          ttlDays: 60,
          executedAtIso: '2026-12-07T12:00:00.000Z',
        });

        expect(infoSpy).toHaveBeenCalledTimes(1);
        const logged = JSON.parse(String(infoSpy.mock.calls[0]?.[0])) as Record<string, unknown>;
        expect(logged).toMatchObject({
          level: 'info',
          event: 'inactivity_purge_completed',
          deleted_users: 1,
          cutoff_iso: boundaryIso,
          ttl_days: 60,
        });
        expect(JSON.stringify(logged)).not.toContain('stale@example.com');

        const verifyDriver = createSqliteStorageDriver({ filename: dbPath });
        await verifyDriver.migrate();
        expect(await verifyDriver.getUserById('user-stale')).toBeNull();
        expect(await verifyDriver.getUserCredential('user-stale', 'fiainvest')).toBeNull();
        expect(
          await verifyDriver.getActiveTokenByHash('token-stale', '2026-12-07T00:00:00.000Z'),
        ).toBeNull();
        expect(
          await verifyDriver.getActiveWebSessionByHash('session-stale', '2026-12-07T00:00:00.000Z'),
        ).toBeNull();

        expect(await verifyDriver.getUserById('user-boundary')).not.toBeNull();
        expect(await verifyDriver.getUserCredential('user-boundary', 'fiainvest')).not.toBeNull();
        expect(await verifyDriver.getUserById('user-active')).not.toBeNull();
        expect(await verifyDriver.getUserCredential('user-active', 'fiainvest')).not.toBeNull();
        await verifyDriver.close();
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    });

    it('closes storage driver even when purge throws', async () => {
      const close = vi.fn().mockResolvedValue(undefined);
      const migrate = vi.fn().mockResolvedValue(undefined);
      const purgeInactiveUsers = vi.fn().mockRejectedValue(new Error('sqlite busy'));

      await expect(
        runInactivityPurgeWorker(
          { SQLITE_PATH: ':memory:' },
          {
            createStorage: () =>
              ({
                migrate,
                purgeInactiveUsers,
                close,
              }) as unknown as ReturnType<typeof createSqliteStorageDriver>,
          },
        ),
      ).rejects.toThrow('sqlite busy');

      expect(migrate).toHaveBeenCalledTimes(1);
      expect(close).toHaveBeenCalledTimes(1);
    });
  });

  describe('Deployment artifacts', () => {
    it('provides the CLI entrypoint and systemd timer/service examples', () => {
      const binPath = join(REPO_ROOT, 'apps/mcp-gateway/bin/purge-inactive-users.mjs');
      const servicePath = join(REPO_ROOT, 'deploy/mcphub-purge.service');
      const timerPath = join(REPO_ROOT, 'deploy/mcphub-purge.timer');

      expect(existsSync(binPath)).toBe(true);
      expect(readFileSync(binPath, 'utf8')).toContain('runInactivityPurgeWorker');
      expect(existsSync(servicePath)).toBe(true);
      expect(readFileSync(servicePath, 'utf8')).toContain('purge-inactive-users.mjs');
      expect(existsSync(timerPath)).toBe(true);
      expect(readFileSync(timerPath, 'utf8')).toContain('OnCalendar=');
    });
  });
});
