import { describe, expect, it } from 'vitest';
import { BLOCKED_COMMANDS } from '../src/catalog/overrides.js';
import { getCommand } from '../src/catalog/query.js';
import type { ApiTargetConfig, SshTargetConfig } from '../src/config/env.js';
import { loadEnvConfig } from '../src/config/env.js';
import { evaluateAndValidateInvocation, evaluatePolicy } from '../src/security/policy.js';
import {
  buildDryRunPreview,
  buildRemoteHestiaCommand,
  posixQuote,
  resolveHestiaBinaryPath,
} from '../src/security/posix-quote.js';
import {
  collectTargetSecrets,
  REDACTED_MARKER,
  redactError,
  redactText,
} from '../src/security/redact.js';
import type { TargetPolicy } from '../src/security/types.js';
import {
  isValidCanonicalIpv4,
  validateArgValue,
  validateCommandArgs,
} from '../src/security/validators.js';

function makePolicy(overrides: Partial<TargetPolicy> = {}): TargetPolicy {
  return {
    allowWrite: false,
    allowDestructive: false,
    allowSystem: false,
    allowNonInteractiveConfirm: false,
    allowUnverifiedVersion: false,
    allowInsecureHttp: false,
    timeoutMs: 30_000,
    longRunningTimeoutMs: 300_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  };
}

function makeApiTarget(policyOverrides: Partial<TargetPolicy> = {}): ApiTargetConfig {
  return {
    id: 'test-api',
    transport: 'api',
    apiUrl: 'https://panel.example.test:8083',
    accessKey: 'TEST_ACCESS_KEY_123456',
    secretKey: 'TEST_SECRET_KEY_ABCDEF',
    expectedVersion: '1.10.10',
    policy: makePolicy(policyOverrides),
  };
}

function makeSshTarget(policyOverrides: Partial<TargetPolicy> = {}): SshTargetConfig {
  return {
    id: 'test-ssh',
    transport: 'ssh',
    host: 'host.example.test',
    port: 22,
    user: 'opsuser',
    sshExecMode: 'sudo',
    strictHostKeyChecking: 'yes',
    binDir: '/usr/local/hestia/bin',
    expectedVersion: '1.10.10',
    policy: makePolicy(policyOverrides),
  };
}

describe('security/validators', () => {
  it('accepts valid values for every ArgType', () => {
    expect(validateArgValue('user', 'admin_01').ok).toBe(true);
    expect(validateArgValue('domain', 'sub.example.test').ok).toBe(true);
    expect(validateArgValue('domain', '*.example.test').ok).toBe(true);
    expect(validateArgValue('ip', '192.0.2.15').ok).toBe(true);
    expect(validateArgValue('ip', '192.0.2.0/24').ok).toBe(true);
    expect(validateArgValue('ip', '2001:db8::1').ok).toBe(true);
    expect(validateArgValue('email', 'ops+alerts@example.test').ok).toBe(true);
    expect(validateArgValue('dbName', 'app_db-01').ok).toBe(true);
    expect(validateArgValue('path', '/home/opsuser/web/example.test/public_html').ok).toBe(true);
    expect(validateArgValue('format', 'json').ok).toBe(true);
    expect(validateArgValue('yesno', 'yes').ok).toBe(true);
    expect(validateArgValue('port', '443').ok).toBe(true);
    expect(validateArgValue('port', '8000-8010').ok).toBe(true);
    expect(validateArgValue('protocol', 'TCP').ok).toBe(true);
    expect(validateArgValue('snapshotId', 'latest').ok).toBe(true);
    expect(validateArgValue('snapshotId', 'a1b2c3d4e5f6').ok).toBe(true);
    expect(validateArgValue('identifier', 'Europe/Lisbon').ok).toBe(true);
    expect(validateArgValue('identifier', '*/5').ok).toBe(true);
    expect(validateArgValue('secret', 'MockP@ssw0rd!99').ok).toBe(true);
    expect(
      validateArgValue(
        'textSafe',
        'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKey ops@example.test',
      ).ok,
    ).toBe(true);
  });

  it('rejects NUL, control characters, newlines, and leading dash flag abuse across types', () => {
    const types = [
      'user',
      'domain',
      'ip',
      'email',
      'dbName',
      'path',
      'format',
      'yesno',
      'port',
      'protocol',
      'snapshotId',
      'identifier',
      'secret',
      'textSafe',
    ] as const;

    for (const type of types) {
      expect(validateArgValue(type, 'val\x00evil').ok).toBe(false);
      expect(validateArgValue(type, 'val\nwhoami').ok).toBe(false);
      expect(validateArgValue(type, 'val\r\nid').ok).toBe(false);
      expect(validateArgValue(type, 'val\x1b[31m').ok).toBe(false);
      expect(validateArgValue(type, '-rf').ok).toBe(false);
      expect(validateArgValue(type, '--option').ok).toBe(false);
      expect(validateArgValue(type, '').ok).toBe(false);
    }
  });

  it('rejects non-canonical IPv4 literals (octal, hex, short, integer, out-of-range)', () => {
    expect(isValidCanonicalIpv4('192.0.2.1')).toBe(true);
    expect(isValidCanonicalIpv4('0.0.0.0')).toBe(true);

    const nonCanonical = [
      '0177.0.0.1',
      '0x7f.0.0.1',
      '127.1',
      '2130706433',
      '192.168.01.1',
      '256.0.0.1',
      '192.0.2.1 ',
      '192.0.2',
    ];
    for (const candidate of nonCanonical) {
      expect(isValidCanonicalIpv4(candidate)).toBe(false);
      expect(validateArgValue('ip', candidate).ok).toBe(false);
    }
    expect(validateArgValue('ip', '192.0.2.1/33').ok).toBe(false);
  });

  it('rejects path traversal and backslash Windows paths', () => {
    expect(validateArgValue('path', '../etc/passwd').ok).toBe(false);
    expect(validateArgValue('path', '/home/user/../../etc/shadow').ok).toBe(false);
    expect(validateArgValue('path', '..').ok).toBe(false);
    expect(validateArgValue('path', 'folder\\file.txt').ok).toBe(false);
  });

  it('rejects invalid format, yesno, port, protocol, and snapshotId values', () => {
    expect(validateArgValue('format', 'xml').ok).toBe(false);
    expect(validateArgValue('yesno', 'true').ok).toBe(false);
    expect(validateArgValue('port', '0').ok).toBe(false);
    expect(validateArgValue('port', '65536').ok).toBe(false);
    expect(validateArgValue('port', '9000-8000').ok).toBe(false);
    expect(validateArgValue('protocol', 'gopher').ok).toBe(false);
    expect(validateArgValue('snapshotId', '../snap').ok).toBe(false);
    expect(validateArgValue('snapshotId', 'nothex!').ok).toBe(false);
  });

  it('validates command arity and redacts secret-typed arguments', () => {
    const changePass = getCommand('v-change-user-password');
    expect(changePass).toBeDefined();
    if (!changePass) return;

    const missing = validateCommandArgs(changePass, ['opsuser']);
    expect(missing.ok).toBe(false);

    const extra = validateCommandArgs(changePass, ['opsuser', 'SuperSecret#1', 'extra']);
    expect(extra.ok).toBe(false);

    const valid = validateCommandArgs(changePass, ['opsuser', 'SuperSecret#1']);
    expect(valid.ok).toBe(true);
    if (valid.ok) {
      expect(valid.args).toEqual(['opsuser', 'SuperSecret#1']);
      expect(valid.redactedArgs).toEqual(['opsuser', REDACTED_MARKER]);
      expect(valid.validatedArgs[1]?.isSecret).toBe(true);
    }

    const badSecret = validateCommandArgs(changePass, ['opsuser', 'bad\nSuperSecret#1']);
    expect(badSecret.ok).toBe(false);
    if (!badSecret.ok) {
      expect(badSecret.errors.join(' ')).not.toContain('SuperSecret#1');
    }
  });

  it('enforces catalog validator overrides for V-01, V-02, V-06, and V-08 without breaking legitimate identifiers', () => {
    // Legitimate identifier values remain allowed on general identifier args (timezone, cron).
    const tzCmd = getCommand('v-change-sys-timezone')!;
    expect(validateCommandArgs(tzCmd, ['Europe/Lisbon']).ok).toBe(true);
    const cronCmd = getCommand('v-add-cron-job')!;
    expect(validateCommandArgs(cronCmd, ['opsuser', '*/5', '0', '*', '*', '*', '/bin/true']).ok).toBe(true);

    // V-01: v-dump-database file basename & compression enum
    const dumpCmd = getCommand('v-dump-database')!;
    expect(validateCommandArgs(dumpCmd, ['opsuser', 'opsuser_db', 'dump_1.sql', 'zstd']).ok).toBe(true);
    expect(validateCommandArgs(dumpCmd, ['opsuser', 'opsuser_db', '', '9']).ok).toBe(true);
    expect(validateCommandArgs(dumpCmd, ['opsuser', 'opsuser_db', '/etc/cron.d/pwn']).ok).toBe(false);
    expect(validateCommandArgs(dumpCmd, ['opsuser', 'opsuser_db', '.hidden.sql']).ok).toBe(false);
    expect(validateCommandArgs(dumpCmd, ['opsuser', 'opsuser_db', 'foo..bar.sql']).ok).toBe(false);
    expect(validateCommandArgs(dumpCmd, ['opsuser', 'opsuser_db', 'dump.sql', 'gzip; id']).ok).toBe(false);

    // V-02: redirect and proxy extensions
    const redirectCmd = getCommand('v-add-web-domain-redirect')!;
    expect(validateCommandArgs(redirectCmd, ['opsuser', 'example.com', 'www.example.com', '301']).ok).toBe(true);
    expect(validateCommandArgs(redirectCmd, ['opsuser', 'example.com', 'https://www.example.com/app?a=1', '301']).ok).toBe(true);
    expect(
      validateCommandArgs(redirectCmd, ['opsuser', 'example.com', 'example.com; } location /x { alias /etc/; } #', '301']).ok,
    ).toBe(false);
    expect(validateCommandArgs(redirectCmd, ['opsuser', 'example.com', 'https://example.com/#frag', '301']).ok).toBe(false);
    expect(validateCommandArgs(redirectCmd, ['opsuser', 'example.com', 'javascript:alert(1)', '301']).ok).toBe(false);

    const proxyTplCmd = getCommand('v-change-web-domain-proxy-tpl')!;
    expect(validateCommandArgs(proxyTplCmd, ['opsuser', 'example.com', 'caching', 'jpg,png,webp']).ok).toBe(true);
    expect(validateCommandArgs(proxyTplCmd, ['opsuser', 'example.com', 'caching', 'jpg) { return 200 ok;']).ok).toBe(false);
    expect(validateCommandArgs(proxyTplCmd, ['opsuser', 'example.com', 'foo/bar']).ok).toBe(false);

    // V-06: ALIAS, ACCOUNT, TEMPLATE, PACKAGE strict validation
    const aliasCmd = getCommand('v-add-mail-account-alias')!;
    expect(validateCommandArgs(aliasCmd, ['opsuser', 'example.com', 'info', 'sales']).ok).toBe(true);
    expect(validateCommandArgs(aliasCmd, ['opsuser', 'example.com', 'ops+1', 'sales@example.com']).ok).toBe(true);
    expect(validateCommandArgs(aliasCmd, ['opsuser', 'example.com', 'info', 'sales:root@localhost']).ok).toBe(false);
    expect(validateCommandArgs(aliasCmd, ['opsuser', 'example.com', 'info', 'a,b']).ok).toBe(false);
    expect(validateCommandArgs(aliasCmd, ['opsuser', 'example.com', 'info', '*']).ok).toBe(false);
    expect(validateCommandArgs(aliasCmd, ['opsuser', 'example.com', 'info', '/etc/passwd']).ok).toBe(false);
    expect(validateCommandArgs(aliasCmd, ['opsuser', 'example.com', '.info', 'sales']).ok).toBe(false);
    expect(validateCommandArgs(aliasCmd, ['opsuser', 'example.com', 'info:x', 'sales']).ok).toBe(false);

    const pkgCmd = getCommand('v-change-user-package')!;
    expect(validateCommandArgs(pkgCmd, ['opsuser', 'default']).ok).toBe(true);
    expect(validateCommandArgs(pkgCmd, ['opsuser', '/etc/passwd']).ok).toBe(false);
    expect(validateCommandArgs(pkgCmd, ['opsuser', '.hidden']).ok).toBe(false);
    expect(validateCommandArgs(pkgCmd, ['opsuser', 'pkg:evil']).ok).toBe(false);

    // V-08: v-restore-user / v-schedule-user-restore archive & udir
    for (const restoreName of ['v-restore-user', 'v-schedule-user-restore'] as const) {
      const restoreCmd = getCommand(restoreName)!;
      expect(validateCommandArgs(restoreCmd, ['opsuser', 'opsuser.2026-12-03_01-00-00.tar']).ok).toBe(true);
      expect(
        validateCommandArgs(restoreCmd, ['opsuser', 'opsuser.2026-12-03_01-00-00.tar.zst', 'yes', 'no', 'no', 'yes', 'no', 'Documents,dir2']).ok,
      ).toBe(true);
      expect(validateCommandArgs(restoreCmd, ['opsuser', '---.tar']).ok).toBe(false);
      expect(validateCommandArgs(restoreCmd, ['opsuser', '..evil.tar']).ok).toBe(false);
      expect(validateCommandArgs(restoreCmd, ['opsuser', '.hidden.tar']).ok).toBe(false);
      expect(validateCommandArgs(restoreCmd, ['opsuser', '/etc/passwd']).ok).toBe(false);
      expect(
        validateCommandArgs(restoreCmd, ['opsuser', 'opsuser.2026-12-03_01-00-00.tar', 'yes', 'no', 'no', 'yes', 'no', '/etc; id']).ok,
      ).toBe(false);
      expect(
        validateCommandArgs(restoreCmd, ['opsuser', 'opsuser.2026-12-03_01-00-00.tar', 'yes', 'no', 'no', 'yes', 'no', '.ssh']).ok,
      ).toBe(false);
    }
  });
});

describe('security/posix-quote', () => {
  it('escapes single quotes and shell metacharacters safely', () => {
    expect(posixQuote('simple')).toBe("'simple'");
    expect(posixQuote("it's a test")).toBe("'it'\\''s a test'");
    expect(posixQuote('$(id); rm -rf /')).toBe("'$(id); rm -rf /'");
    expect(() => posixQuote('bad\x00value')).toThrow();
    expect(() => posixQuote('bad\nvalue')).toThrow();
  });

  it('enforces strict HestiaCP binary path regex', () => {
    expect(resolveHestiaBinaryPath('v-list-users')).toBe('/usr/local/hestia/bin/v-list-users');
    expect(() => resolveHestiaBinaryPath('v-list-users', '/tmp')).toThrow();
    expect(() => resolveHestiaBinaryPath('v-list-users', '/usr/local/hestia/bin/../sbin')).toThrow();
    expect(() => resolveHestiaBinaryPath('sh')).toThrow();
    expect(() => resolveHestiaBinaryPath('v-list-users;id')).toThrow();
  });

  it('builds remote commands in direct and sudo modes and redacted dry-run previews', () => {
    expect(
      buildRemoteHestiaCommand({
        commandName: 'v-list-users',
        args: ['json'],
        execMode: 'direct',
      }),
    ).toBe("/usr/local/hestia/bin/v-list-users 'json'");

    expect(
      buildRemoteHestiaCommand({
        commandName: 'v-list-users',
        args: ['json'],
        execMode: 'sudo',
      }),
    ).toBe("sudo -n /usr/local/hestia/bin/v-list-users 'json'");

    const sshTarget = makeSshTarget({ allowWrite: true });
    const evalResult = evaluateAndValidateInvocation({
      target: sshTarget,
      commandName: 'v-change-user-password',
      rawArgs: ['opsuser', 'VerySecretPassword99'],
      dryRun: true,
    });
    expect(evalResult.allowed).toBe(true);
    if (evalResult.allowed && evalResult.dryRunPreview) {
      expect(evalResult.dryRunPreview.posixCommandPreview).toBe(
        "sudo -n /usr/local/hestia/bin/v-change-user-password 'opsuser' '[REDACTED]'",
      );
      expect(evalResult.dryRunPreview.posixCommandPreview).not.toContain('VerySecretPassword99');
    }

    const previewDirect = buildDryRunPreview(
      {
        targetId: 't1',
        command: getCommand('v-list-users')!,
        args: ['json'],
        validatedArgs: [],
        redactedArgs: ['json'],
        timeoutMs: 30_000,
        maxOutputBytes: 1024,
      },
      { execMode: 'direct' },
    );
    expect(previewDirect.posixCommandPreview).toBe("/usr/local/hestia/bin/v-list-users 'json'");
  });
});

describe('security/redact', () => {
  it('redacts explicit secrets, URL-encoded secrets, PEM keys, Bearer headers, and key=value patterns', () => {
    const rawSecret = 'sec+ret/val=123';
    const sample = [
      `access_key=AK_SAMPLE_123&secret_key=${encodeURIComponent(rawSecret)}`,
      `Authorization: Bearer token_sample_xyz_9876`,
      `{"access_key":"AK_JSON_1","secret_key":"SK_JSON_2","password":"pw_value"}`,
      `-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8=\n-----END PRIVATE KEY-----`,
      `raw secret leaked: ${rawSecret}`,
    ].join('\n');

    const redacted = redactText(sample, ['AK_SAMPLE_123', rawSecret]);
    expect(redacted).not.toContain('AK_SAMPLE_123');
    expect(redacted).not.toContain(rawSecret);
    expect(redacted).not.toContain(encodeURIComponent(rawSecret));
    expect(redacted).not.toContain('token_sample_xyz_9876');
    expect(redacted).not.toContain('AK_JSON_1');
    expect(redacted).not.toContain('SK_JSON_2');
    expect(redacted).not.toContain('pw_value');
    expect(redacted).not.toContain('MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8=');
    expect(redacted).toContain(REDACTED_MARKER);
  });

  it('redacts Error messages and causes', () => {
    const target = makeApiTarget();
    const secrets = collectTargetSecrets(target);
    const err = new Error(`Request failed with access_key=${target.accessKey}`, {
      cause: new Error(`secret=${target.secretKey}`),
    });
    const text = redactError(err, secrets);
    expect(text).not.toContain(target.accessKey);
    expect(text).not.toContain(target.secretKey);
    expect(text).toContain(REDACTED_MARKER);
  });

  it('redacts POSIX single-quote escaped secrets and 1-2 char secrets without corrupting unrelated output', () => {
    const quoteSecret = "p@ss'word";
    const posixCmd = `Command failed: sudo -n /usr/local/hestia/bin/v-add-user 'bob' ${posixQuote(quoteSecret)} 'bob@example.com'`;
    const redactedQuote = redactText(posixCmd, [quoteSecret]);
    expect(redactedQuote).not.toContain("p@ss'\\''word");
    expect(redactedQuote).not.toContain(quoteSecret);
    expect(redactedQuote).toContain(REDACTED_MARKER);

    // 1-2 char secrets must be redacted in CLI/API arg contexts without corrupting JSON/words/exit codes.
    const shortSecrets = ['pw', 'x', 'ok', '0', "a'"];
    const cleanJson = '{"status":"ok","command":"v-add-user","exitCode":0,"stdout":"pasta"}';
    expect(redactText(cleanJson, shortSecrets)).toBe(cleanJson);

    const shortCli =
      "sudo -n /usr/local/hestia/bin/v-add-user 'bob' 'pw' 'bob@example.com' && v-change-mail-account-password 'bob' 'example.com' 'info' 'a'\\'''";
    const redactedShortCli = redactText(shortCli, shortSecrets);
    expect(redactedShortCli).not.toContain("'pw'");
    expect(redactedShortCli).not.toContain("a'\\''");
    expect(redactedShortCli).toContain(`'${REDACTED_MARKER}'`);

    const shortApi = 'cmd=v-add-user&arg1=bob&arg2=pw&arg3=bob%40example.com';
    const redactedShortApi = redactText(shortApi, shortSecrets);
    expect(redactedShortApi).toBe('cmd=v-add-user&arg1=bob&arg2=[REDACTED]&arg3=bob%40example.com');
  });
});

describe('security/policy', () => {
  it('denies unknown and malformed commands fail-closed', () => {
    const target = makeApiTarget();
    expect(
      evaluatePolicy({ target, commandName: 'v-nonexistent-command' }),
    ).toMatchObject({ allowed: false, reasonCode: 'UNKNOWN_COMMAND' });

    expect(
      evaluatePolicy({ target, commandName: 'v-list-users;id' }),
    ).toMatchObject({ allowed: false, reasonCode: 'UNKNOWN_COMMAND' });
  });

  it('denies every blocked command even when all policy risk flags are enabled', () => {
    const permissiveTarget = makeApiTarget({
      allowWrite: true,
      allowDestructive: true,
      allowSystem: true,
      allowUnverifiedVersion: true,
    });

    for (const blockedName of Object.keys(BLOCKED_COMMANDS)) {
      const decision = evaluatePolicy({
        target: permissiveTarget,
        commandName: blockedName,
      });
      expect(decision.allowed).toBe(false);
      if (!decision.allowed) {
        expect(decision.reasonCode).toBe('BLOCKED_COMMAND');
      }
    }
  });

  it('enforces risk opt-ins for read, write, destructive, and system commands', () => {
    const readOnly = makeApiTarget();

    expect(evaluatePolicy({ target: readOnly, commandName: 'v-list-users' }).allowed).toBe(true);
    expect(evaluatePolicy({ target: readOnly, commandName: 'v-add-user' })).toMatchObject({
      allowed: false,
      reasonCode: 'RISK_NOT_ALLOWED',
    });
    expect(evaluatePolicy({ target: readOnly, commandName: 'v-delete-user' })).toMatchObject({
      allowed: false,
      reasonCode: 'RISK_NOT_ALLOWED',
    });
    expect(evaluatePolicy({ target: readOnly, commandName: 'v-restart-service' })).toMatchObject({
      allowed: false,
      reasonCode: 'RISK_NOT_ALLOWED',
    });

    const writeEnabled = makeApiTarget({ allowWrite: true });
    expect(evaluatePolicy({ target: writeEnabled, commandName: 'v-add-user' }).allowed).toBe(true);
    expect(evaluatePolicy({ target: writeEnabled, commandName: 'v-delete-user' }).allowed).toBe(
      false,
    );

    const destructiveEnabled = makeApiTarget({ allowDestructive: true });
    expect(
      evaluatePolicy({ target: destructiveEnabled, commandName: 'v-delete-user' }).allowed,
    ).toBe(true);

    const systemEnabled = makeApiTarget({ allowSystem: true });
    expect(
      evaluatePolicy({ target: systemEnabled, commandName: 'v-restart-service' }).allowed,
    ).toBe(true);
  });

  it('enforces UNVERIFIED_VERSION for non-read commands only unless opted in', () => {
    const target = makeApiTarget({ allowWrite: true, allowUnverifiedVersion: false });

    const readDrift = evaluatePolicy({
      target,
      commandName: 'v-list-users',
      detectedVersion: '1.9.4',
    });
    expect(readDrift.allowed).toBe(true);

    const writeDrift = evaluatePolicy({
      target,
      commandName: 'v-add-user',
      detectedVersion: '1.9.4',
    });
    expect(writeDrift).toMatchObject({
      allowed: false,
      reasonCode: 'UNVERIFIED_VERSION',
    });

    const writeSame = evaluatePolicy({
      target,
      commandName: 'v-add-user',
      detectedVersion: '1.10.10',
    });
    expect(writeSame.allowed).toBe(true);

    const allowUnverified = makeApiTarget({ allowWrite: true, allowUnverifiedVersion: true });
    expect(
      evaluatePolicy({
        target: allowUnverified,
        commandName: 'v-add-user',
        detectedVersion: '1.9.4',
      }).allowed,
    ).toBe(true);
  });

  it('uses longRunningTimeoutMs for long-running commands and enforces INVALID_ARGUMENTS', () => {
    const target = makeApiTarget({ allowWrite: true });
    const backupEval = evaluateAndValidateInvocation({
      target,
      commandName: 'v-backup-user',
      rawArgs: ['opsuser', 'yes'],
    });
    expect(backupEval.allowed).toBe(true);
    if (backupEval.allowed) {
      expect(backupEval.invocation.timeoutMs).toBe(300_000);
    }

    const badEval = evaluateAndValidateInvocation({
      target,
      commandName: 'v-list-web-domain',
      rawArgs: ['opsuser', '../evil.test'],
    });
    expect(badEval.allowed).toBe(false);
    if (!badEval.allowed) {
      expect(badEval.decision.reasonCode).toBe('INVALID_ARGUMENTS');
    }
  });

  it('loads fail-closed defaults and HESTIACP_* environment variables', () => {
    const empty = loadEnvConfig({});
    expect(empty.defaultTarget).toBeUndefined();
    expect(empty.defaultPolicy.allowWrite).toBe(false);
    expect(empty.defaultPolicy.allowDestructive).toBe(false);
    expect(empty.defaultPolicy.allowSystem).toBe(false);
    expect(empty.defaultPolicy.allowUnverifiedVersion).toBe(false);
    expect(empty.defaultPolicy.allowInsecureHttp).toBe(false);
    expect(empty.expectedVersion).toBe('1.10.10');

    const sshLoaded = loadEnvConfig({
      HESTIACP_SSH_HOST: 'panel.example.test',
      HESTIACP_SSH_USER: 'hestia-mcp',
      HESTIACP_SSH_EXEC_MODE: 'sudo',
      HESTIACP_ALLOW_WRITE: 'true',
      HESTIACP_ALLOW_NON_INTERACTIVE_CONFIRM: 'true',
    });
    expect(empty.defaultPolicy.allowNonInteractiveConfirm).toBe(false);
    expect(sshLoaded.defaultTarget?.transport).toBe('ssh');
    expect(sshLoaded.defaultTarget?.policy.allowWrite).toBe(true);
    expect(sshLoaded.defaultTarget?.policy.allowDestructive).toBe(false);
    expect(sshLoaded.defaultTarget?.policy.allowNonInteractiveConfirm).toBe(true);
  });

  it('allows empty-string placeholders only for optional positional arguments', () => {
    const leCmd = getCommand('v-add-letsencrypt-domain');
    expect(leCmd).toBeDefined();
    if (!leCmd) return;

    const validOptionalPlaceholder = validateCommandArgs(leCmd, [
      'opsuser',
      'mail.example.test',
      '',
      'yes',
    ]);
    expect(validOptionalPlaceholder.ok).toBe(true);
    if (validOptionalPlaceholder.ok) {
      expect(validOptionalPlaceholder.args).toEqual([
        'opsuser',
        'mail.example.test',
        '',
        'yes',
      ]);
    }

    const emptyRequired = validateCommandArgs(leCmd, ['', 'mail.example.test']);
    expect(emptyRequired.ok).toBe(false);
  });

  it('fails closed on null detectedVersion for non-read commands unless allowUnverifiedVersion=true', () => {
    const strictWrite = makeApiTarget({ allowWrite: true, allowUnverifiedVersion: false });
    const denied = evaluatePolicy({
      target: strictWrite,
      commandName: 'v-add-user',
      detectedVersion: null,
    });
    expect(denied).toMatchObject({
      allowed: false,
      reasonCode: 'UNVERIFIED_VERSION',
    });

    const cronWrite = evaluatePolicy({
      target: strictWrite,
      commandName: 'v-add-cron-job',
      detectedVersion: '1.10.10',
    });
    expect(cronWrite).toMatchObject({
      allowed: false,
      reasonCode: 'RISK_NOT_ALLOWED',
    });
  });
});
