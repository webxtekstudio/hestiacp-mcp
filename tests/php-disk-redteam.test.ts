import { describe, expect, it } from 'vitest';
import { createDefaultPlatformProfile } from '../src/platform/profile.js';
import {
  parsePhpErrorDigest,
  parsePhpErrorDigestOutput,
} from '../src/tools/host/php-error-digest.js';
import { EXT_PROBE_IDS, registerExtProbes } from '../src/transport/ssh/ext-probes.js';
import { getSshProbe } from '../src/transport/ssh/probe-registry.js';

describe('Red Team regression tests for PHP error digest & disk usage SSH probes (V-15, V-16, V-24, V-25)', () => {
  registerExtProbes();

  it('V-15: does not count FastCGI sent in stderr on PHP notices/warnings as upstreamTimeouts, while catching real timeouts', () => {
    const nonce = '11223344aabb';
    const raw = [
      `---PHP_FPM_LOGS:${nonce}---`,
      `---DOMAIN_ERROR_LOGS:${nonce}---`,
      `__DOMAIN_LOG__:${nonce}=example.com`,
      '2026/12/04 00:11:10 [error] 123#0: *1 FastCGI sent in stderr: "PHP message: PHP Notice: Undefined variable" while reading response header from upstream',
      '2026/12/04 00:11:11 [error] 123#0: *2 FastCGI sent in stderr: "PHP message: PHP Fatal error: Uncaught Error: connection failed" while reading response header from upstream',
      '2026/12/04 00:11:12 [error] 123#0: *3 upstream timed out (110: Connection timed out) while reading response header from upstream',
      '2026/12/04 00:11:13 [error] FastCGI: comm with server "/run/php/php8.3-fpm.sock" aborted: idle timeout (30 sec)',
      '2026/12/04 00:11:14 [error] mod_fcgid: read data timeout in 45 seconds',
      `UNREADABLE_DOMAIN_LOGS:${nonce}=0`,
    ].join('\n');

    const parsed = parsePhpErrorDigestOutput(raw, nonce);
    expect(parsed.upstreamTimeoutsCount).toBe(3);
    expect(parsed.fatalErrorsCount).toBe(1);
    expect(parsed.phpWarningsCount).toBe(1);
    expect(parsed.byDomain[0]?.upstreamTimeouts).toBe(3);
    expect(parsed.byDomain[0]?.sampleSignatures.some((s) => s.includes('PHP Notice'))).toBe(false);
  });

  it('V-16: isolates PHP error digest sections and metadata markers with per-invocation hex nonces and caps php*-fpm.log output', () => {
    const realNonce = 'deadbeefcafebabe';
    const spoofedStdout = [
      `---PHP_FPM_LOGS:${realNonce}---`,
      `__PHP_VER__:${realNonce}=8.3`,
      '[04-Dec-2026 00:10:00] WARNING: [pool app] server reached pm.max_children setting (10)',
      '---DOMAIN_ERROR_LOGS---',
      '__DOMAIN_LOG__=spoofed.example',
      `__DOMAIN_LOG__:${realNonce}=spoofed-in-fpm.example`,
      'UNREADABLE_DOMAIN_LOGS=999',
      `UNREADABLE_DOMAIN_LOGS:${realNonce}=777`,
      `---DOMAIN_ERROR_LOGS:${realNonce}---`,
      `__DOMAIN_LOG__:${realNonce}=real.example`,
      '2026/12/04 00:11:10 [error] PHP Parse error: syntax error',
      `__DOMAIN_LOG__:${realNonce}=bad domain with spaces`,
      '2026/12/04 00:11:15 [error] PHP Fatal error: ignored after invalid domain marker',
      `UNREADABLE_DOMAIN_LOGS:${realNonce}=1`,
    ].join('\n');

    const parsed = parsePhpErrorDigest(spoofedStdout, [], realNonce);
    expect(parsed.maxChildrenHitsCount).toBe(1);
    expect(parsed.parseErrorsCount).toBe(1);
    expect(parsed.fatalErrorsCount).toBe(0);
    expect(parsed.unreadableDomainLogsCount).toBe(1);
    expect(parsed.byDomain.map((d) => d.domain)).toEqual(['real.example']);

    // Legacy static markers remain supported only when markerNonce is omitted
    const legacyStdout = [
      '---PHP_FPM_LOGS---',
      '__PHP_VER__=8.3',
      '[04-Dec-2026 00:10:00] WARNING: [pool app] server reached pm.max_children setting (10)',
      '---DOMAIN_ERROR_LOGS---',
      '__DOMAIN_LOG__=legacy.example',
      '2026/12/04 00:11:10 [error] PHP Fatal error: Boom',
      'UNREADABLE_DOMAIN_LOGS=0',
    ].join('\n');
    const legacyParsed = parsePhpErrorDigestOutput(legacyStdout);
    expect(legacyParsed.maxChildrenHitsCount).toBe(1);
    expect(legacyParsed.fatalErrorsCount).toBe(1);

    // Probe command emits nonced markers, filters/caps php*-fpm.log, and preserves sudoers tail literal
    const profile = createDefaultPlatformProfile();
    const probe = getSshProbe(EXT_PROBE_IDS.phpErrorDigest)!;
    const params = probe.parseParams!({ lines: 500, nonce: realNonce });
    const cmd = probe.buildCommand(params, profile, {
      execMode: 'sudo',
      binDir: '/usr/local/hestia/bin',
    });
    expect(cmd).toContain(`---PHP_FPM_LOGS:${realNonce}---`);
    expect(cmd).toContain(`---DOMAIN_ERROR_LOGS:${realNonce}---`);
    expect(cmd).toContain(`__PHP_VER__:%s=%s`);
    expect(cmd).toContain(`__DOMAIN_LOG__:%s=%s`);
    expect(cmd).toContain(`UNREADABLE_DOMAIN_LOGS:%s=%d`);
    expect(cmd).toContain("sudo -n /usr/bin/tail -n 500 -- '/var/log/php8.3-fpm.log'");
    expect(cmd).toContain('/usr/bin/grep -E -i');
    expect(cmd).toContain('/usr/bin/head -n 100');
    expect(cmd).toContain('/usr/bin/head -c 8192');
  });

  it('V-24: redacts Apache [client <IP>:<port>] (IPv4 and IPv6) and Nginx client: <IP> PII in sampleSignatures', () => {
    const nonce = 'abcdef012345';
    const raw = [
      `---PHP_FPM_LOGS:${nonce}---`,
      `---DOMAIN_ERROR_LOGS:${nonce}---`,
      `__DOMAIN_LOG__:${nonce}=apache.example`,
      '[Wed Dec 04 00:11:10 2026] [php:error] [pid 42] [client 198.51.100.42:54321] PHP Fatal error: Uncaught Exception in /home/u/app.php',
      '[Wed Dec 04 00:11:11 2026] [php:error] [pid 43] [client [2001:db8::1]:55555] PHP Parse error: unexpected token',
      '2026/12/04 00:11:12 [error] 12#0: *9 FastCGI sent in stderr: "PHP message: PHP Fatal error: Memory" while reading response, client: 203.0.113.77',
      `UNREADABLE_DOMAIN_LOGS:${nonce}=0`,
    ].join('\n');

    const parsed = parsePhpErrorDigest(raw, [], nonce);
    const sigs = parsed.byDomain[0]?.sampleSignatures ?? [];
    expect(sigs).toHaveLength(3);
    const joined = sigs.join('\n');
    expect(joined).not.toContain('198.51.100.42');
    expect(joined).not.toContain('54321');
    expect(joined).not.toContain('2001:db8::1');
    expect(joined).not.toContain('55555');
    expect(joined).not.toContain('203.0.113.77');
    expect(joined).toContain('[client <redacted>]');
    expect(joined).toContain('client:<redacted>');
  });

  it('V-25: ext.php_error_digest disables globbing around $recent_logs and ext.disk_usage_breakdown uses du -x + timeout + non-symlink find -type f', () => {
    const profile = createDefaultPlatformProfile();

    const phpProbe = getSshProbe(EXT_PROBE_IDS.phpErrorDigest)!;
    const phpCmd = phpProbe.buildCommand(
      phpProbe.parseParams!({ lines: 200 }),
      profile,
      { execMode: 'direct', binDir: '/usr/local/hestia/bin' },
    );
    expect(phpCmd).toContain('set -f');
    expect(phpCmd).toContain('set +f');
    expect(phpCmd).toContain('[ ! -L "$f" ]');

    const diskProbe = getSshProbe(EXT_PROBE_IDS.diskUsageBreakdown)!;
    const diskCmd = diskProbe.buildCommand(
      diskProbe.parseParams!({}),
      profile,
      { execMode: 'direct', binDir: '/usr/local/hestia/bin' },
    );
    expect(diskCmd).toContain('/usr/bin/timeout 5 /usr/bin/du -x -sm');
    expect(diskCmd).toContain('[ ! -L "$d" ]');
    expect(diskCmd).toContain("find /backup -maxdepth 1 -type f -name '*.tar*'");
    expect(diskCmd).not.toContain('find -L');
  });
});
