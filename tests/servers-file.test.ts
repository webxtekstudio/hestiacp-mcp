import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadEnvConfig } from '../src/config/env.js';
import { loadServersFile } from '../src/config/servers-file.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import type { TargetPolicy } from '../src/security/types.js';

const BASE_POLICY: TargetPolicy = {
  allowWrite: false,
  allowDestructive: false,
  allowSystem: false,
  allowNonInteractiveConfirm: false,
  allowUnverifiedVersion: false,
  allowInsecureHttp: false,
  timeoutMs: 30_000,
  longRunningTimeoutMs: 300_000,
  maxOutputBytes: 1_048_576,
};

describe('HESTIACP_SERVERS_FILE multi-server hybrid profiles', () => {
  const dirs: string[] = [];

  afterEach(() => {
    while (dirs.length > 0) {
      const dir = dirs.pop();
      if (dir) rmSync(dir, { recursive: true, force: true });
    }
  });

  function makeTempDir(): string {
    const dir = mkdtempSync(path.join(tmpdir(), 'hestia-servers-'));
    dirs.push(dir);
    return dir;
  }

  it('loads multiple targets with independent fail-closed policies and env secret indirection', () => {
    const dir = makeTempDir();
    const filePath = path.join(dir, 'servers.json');
    writeFileSync(
      filePath,
      JSON.stringify({
        defaultTarget: 'prod',
        targets: {
          prod: {
            transport: 'ssh',
            host: 'prod.example.test',
            user: 'hestia-mcp',
            sshExecMode: 'sudo',
          },
          staging: {
            transport: 'api',
            apiUrl: 'https://staging.example.test:8083',
            accessKeyEnv: 'STAGING_ACCESS_KEY',
            secretKeyEnv: 'STAGING_SECRET_KEY',
            expectedVersion: '1.10.10',
            policy: {
              allowWrite: true,
            },
          },
        },
      }),
      'utf8',
    );
    if (process.platform !== 'win32') {
      chmodSync(filePath, 0o600);
    }

    const env = {
      HESTIACP_SERVERS_FILE: filePath,
      STAGING_ACCESS_KEY: 'stage_access_key_value',
      STAGING_SECRET_KEY: 'stage_secret_key_value',
    };

    const loaded = loadServersFile(filePath, {
      basePolicy: BASE_POLICY,
      env,
      skipPosixPermissionCheck: true,
    });
    expect(loaded.defaultTargetId).toBe('prod');
    expect(loaded.targets).toHaveLength(2);

    const registry = TargetRegistry.fromEnv(env);
    expect(registry.getDefaultTargetId()).toBe('prod');
    expect(registry.get().id).toBe('prod');
    expect(registry.get('prod').policy.allowWrite).toBe(false);
    expect(registry.get('staging').policy.allowWrite).toBe(true);
    expect(registry.get('staging').policy.allowDestructive).toBe(false);
    expect(registry.getEffectiveSurfaceCapabilities().allowWrite).toBe(true);
    expect(registry.getEffectiveSurfaceCapabilities().allowDestructive).toBe(false);
  });

  it('rejects prototype pollution keys, missing env secrets, insecure HTTP without opt-in, and symlinks', () => {
    const dir = makeTempDir();

    const pollutedPath = path.join(dir, 'polluted.json');
    writeFileSync(
      pollutedPath,
      '{"targets":{"prod":{"transport":"ssh","host":"a.test","user":"u"}},"__proto__":{"polluted":true}}',
      'utf8',
    );
    expect(() =>
      loadServersFile(pollutedPath, { basePolicy: BASE_POLICY, skipPosixPermissionCheck: true }),
    ).toThrow(/Unsafe JSON property key/i);

    const missingSecretPath = path.join(dir, 'missing-secret.json');
    writeFileSync(
      missingSecretPath,
      JSON.stringify({
        targets: {
          api1: {
            transport: 'api',
            apiUrl: 'https://panel.example.test:8083',
            accessKeyEnv: 'UNSET_ACCESS_KEY',
            secretKeyEnv: 'UNSET_SECRET_KEY',
          },
        },
      }),
      'utf8',
    );
    expect(() =>
      loadServersFile(missingSecretPath, {
        basePolicy: BASE_POLICY,
        env: {},
        skipPosixPermissionCheck: true,
      }),
    ).toThrow(/unset or empty/i);

    const insecurePath = path.join(dir, 'insecure.json');
    writeFileSync(
      insecurePath,
      JSON.stringify({
        targets: {
          api1: {
            transport: 'api',
            apiUrl: 'http://127.0.0.1:8083',
            accessKey: 'k',
            secretKey: 's',
          },
        },
      }),
      'utf8',
    );
    expect(() =>
      loadServersFile(insecurePath, { basePolicy: BASE_POLICY, skipPosixPermissionCheck: true }),
    ).toThrow(/allowInsecureHttp/i);

    const realTarget = path.join(dir, 'real.json');
    writeFileSync(
      realTarget,
      JSON.stringify({
        targets: { prod: { transport: 'ssh', host: 'p.test', user: 'u' } },
      }),
      'utf8',
    );
    const linkPath = path.join(dir, 'link.json');
    try {
      symlinkSync(realTarget, linkPath);
      expect(() =>
        loadServersFile(linkPath, { basePolicy: BASE_POLICY, skipPosixPermissionCheck: true }),
      ).toThrow(/non-symlink/i);
    } catch {
      // Symlink creation may require elevated privileges on some Windows setups.
    }
  });

  it('validates SSH target fields and binDir at config load and rejects conflicting SERVERS_FILE + single-target env', () => {
    expect(() =>
      loadEnvConfig({
        HESTIACP_TRANSPORT: 'ssh',
        HESTIACP_SSH_HOST: '-oProxyCommand=id',
        HESTIACP_SSH_USER: 'hestia-mcp',
      }),
    ).toThrow(/Invalid SSH host/);

    expect(() =>
      loadEnvConfig({
        HESTIACP_TRANSPORT: 'ssh',
        HESTIACP_SSH_HOST: 'panel.example.test',
        HESTIACP_SSH_USER: 'hestia-mcp',
        HESTIACP_BIN_DIR: '/usr/local/hestia/bin;id',
      }),
    ).toThrow(/Invalid HESTIACP_BIN_DIR/);

    const dir = makeTempDir();
    const badHostPath = path.join(dir, 'bad-host.json');
    writeFileSync(
      badHostPath,
      JSON.stringify({
        targets: {
          prod: {
            transport: 'ssh',
            host: '-oProxyCommand=id',
            user: 'hestia-mcp',
          },
        },
      }),
      'utf8',
    );
    expect(() =>
      loadServersFile(badHostPath, { basePolicy: BASE_POLICY, skipPosixPermissionCheck: true }),
    ).toThrow(/Invalid SSH host/);

    const badBinDirPath = path.join(dir, 'bad-bindir.json');
    writeFileSync(
      badBinDirPath,
      JSON.stringify({
        targets: {
          prod: {
            transport: 'ssh',
            host: 'panel.example.test',
            user: 'hestia-mcp',
            binDir: '/usr/local/bin;id',
          },
        },
      }),
      'utf8',
    );
    expect(() =>
      loadServersFile(badBinDirPath, { basePolicy: BASE_POLICY, skipPosixPermissionCheck: true }),
    ).toThrow(/invalid binDir/i);

    const validPath = path.join(dir, 'valid.json');
    writeFileSync(
      validPath,
      JSON.stringify({
        targets: {
          prod: {
            transport: 'ssh',
            host: 'panel.example.test',
            user: 'hestia-mcp',
          },
        },
      }),
      'utf8',
    );
    if (process.platform !== 'win32') {
      chmodSync(validPath, 0o600);
    }
    expect(() =>
      TargetRegistry.fromEnv({
        HESTIACP_SERVERS_FILE: validPath,
        HESTIACP_SSH_HOST: 'other.example.test',
        HESTIACP_SSH_USER: 'hestia-mcp',
      }),
    ).toThrow(/Configuration conflict/);
  });
});
