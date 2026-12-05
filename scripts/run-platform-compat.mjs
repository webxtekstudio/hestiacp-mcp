/* global console, process */

import { execFile } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

const execFileAsync = promisify(execFile);

function fail(message) {
  throw new Error(`[platform-compat] ${message}`);
}

function assert(condition, message) {
  if (!condition) {
    fail(message);
  }
}

function assertNoNaNOrUndefined(value, label) {
  if (value === undefined) {
    fail(`${label} must not be undefined`);
  }
  if (typeof value === 'number') {
    assert(!Number.isNaN(value), `${label} must not be NaN`);
    return;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    assert(trimmed !== 'NaN' && trimmed !== 'undefined', `${label} contains invalid string "${trimmed}"`);
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoNaNOrUndefined(value[i], `${label}[${i}]`);
    }
    return;
  }
  if (value !== null && typeof value === 'object') {
    for (const [key, entry] of Object.entries(value)) {
      if (entry === undefined) {
        fail(`${label}.${key} must not be undefined`);
      }
      assertNoNaNOrUndefined(entry, `${label}.${key}`);
    }
  }
}

function parseCliArgs(argv) {
  const options = {
    host: process.env.HESTIACP_SSH_HOST ?? '127.0.0.1',
    port: process.env.HESTIACP_SSH_PORT ?? '2222',
    directUser: process.env.COMPAT_DIRECT_USER ?? 'root',
    sudoUser: process.env.COMPAT_SUDO_USER ?? 'hestia-mcp',
    keyPath: process.env.HESTIACP_SSH_PRIVATE_KEY_PATH ?? '',
    knownHostsPath: process.env.HESTIACP_SSH_KNOWN_HOSTS_PATH ?? '',
    modes: ['direct', 'sudo'],
    stubFixture: process.env.COMPAT_STUB_FIXTURE === 'true',
    toolsets: process.env.HESTIACP_TOOLSETS ?? 'ops',
    distro: process.env.COMPAT_DISTRO ?? 'unknown',
    serverEntry: path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist', 'index.js'),
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === '--host' && next) {
      options.host = next;
      i += 1;
    } else if (arg === '--port' && next) {
      options.port = next;
      i += 1;
    } else if (arg === '--direct-user' && next) {
      options.directUser = next;
      i += 1;
    } else if (arg === '--sudo-user' && next) {
      options.sudoUser = next;
      i += 1;
    } else if (arg === '--key' && next) {
      options.keyPath = next;
      i += 1;
    } else if (arg === '--known-hosts' && next) {
      options.knownHostsPath = next;
      i += 1;
    } else if (arg === '--modes' && next) {
      options.modes = next
        .split(',')
        .map((m) => m.trim())
        .filter((m) => m.length > 0);
      i += 1;
    } else if (arg === '--stub-fixture') {
      options.stubFixture = true;
    } else if (arg === '--toolsets' && next) {
      options.toolsets = next;
      i += 1;
    } else if (arg === '--distro' && next) {
      options.distro = next;
      i += 1;
    } else if (arg === '--server-entry' && next) {
      options.serverEntry = path.resolve(next);
      i += 1;
    } else if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: node scripts/run-platform-compat.mjs --key <path> --known-hosts <path> [--host 127.0.0.1] [--port 2222] [--direct-user root] [--sudo-user hestia-mcp] [--modes direct,sudo] [--stub-fixture] [--toolsets ops] [--distro label]',
      );
      process.exit(0);
    }
  }

  assert(options.keyPath.length > 0, 'Missing --key or HESTIACP_SSH_PRIVATE_KEY_PATH');
  assert(options.knownHostsPath.length > 0, 'Missing --known-hosts or HESTIACP_SSH_KNOWN_HOSTS_PATH');
  assert(options.modes.length > 0, 'At least one mode (direct or sudo) must be specified');
  for (const mode of options.modes) {
    assert(mode === 'direct' || mode === 'sudo', `Unsupported mode "${mode}"`);
  }

  return options;
}

function buildServerEnv(options, mode) {
  const user = mode === 'direct' ? options.directUser : options.sudoUser;
  const env = {};
  for (const [key, val] of Object.entries(process.env)) {
    if (typeof val === 'string' && !key.startsWith('HESTIACP_')) {
      env[key] = val;
    }
  }
  env.HESTIACP_TRANSPORT = 'ssh';
  env.HESTIACP_SSH_HOST = options.host;
  env.HESTIACP_SSH_PORT = String(options.port);
  env.HESTIACP_SSH_USER = user;
  env.HESTIACP_SSH_PRIVATE_KEY_PATH = options.keyPath;
  env.HESTIACP_SSH_KNOWN_HOSTS_PATH = options.knownHostsPath;
  env.HESTIACP_SSH_EXEC_MODE = mode;
  env.HESTIACP_SSH_STRICT_HOST_KEY_CHECKING = 'yes';
  env.HESTIACP_TOOLSETS = options.toolsets;
  env.HESTIACP_ALLOW_UNVERIFIED_VERSION = 'true';
  return env;
}

function getStructured(result, toolName) {
  assert(result && typeof result === 'object', `${toolName}: missing callTool result`);
  const sc = result.structuredContent;
  assert(sc && typeof sc === 'object' && !Array.isArray(sc), `${toolName}: missing structuredContent`);
  assertNoNaNOrUndefined(sc, `${toolName}.structuredContent`);
  return sc;
}

async function runModeChecks(options, mode) {
  const sshUser = mode === 'direct' ? options.directUser : options.sudoUser;
  console.log(`[platform-compat] Starting ${mode} mode check (${options.distro}, user=${sshUser})`);

  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [options.serverEntry],
    env: buildServerEnv(options, mode),
    stderr: 'pipe',
  });

  const stderrLines = [];
  if (transport.stderr) {
    transport.stderr.on('data', (chunk) => {
      stderrLines.push(String(chunk));
    });
  }

  const client = new Client({
    name: 'hestiacp-mcp-platform-compat',
    version: '1.0.0',
  });

  try {
    await client.connect(transport);
    const listed = await client.listTools();
    const toolNames = new Set(listed.tools.map((t) => t.name));

    for (const requiredTool of [
      'hestia_get_capabilities',
      'hestia_list_users',
      'hestia_host_systemd_inspect',
      'hestia_host_resources_inspect',
      'hestia_host_network_inspect',
      'hestia_host_schedule_and_apt_inspect',
    ]) {
      assert(toolNames.has(requiredTool), `${mode}: missing expected tool "${requiredTool}"`);
    }

    // 1. Capabilities
    const capRes = await client.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    assert(!capRes.isError, `${mode}: hestia_get_capabilities returned error`);
    const cap = getStructured(capRes, 'hestia_get_capabilities');
    assert(cap.ok === true, `${mode}: hestia_get_capabilities ok !== true`);

    // 2. Systemd inspect (tolerate container lack of systemd PID 1 gracefully)
    const sysRes = await client.callTool({
      name: 'hestia_host_systemd_inspect',
      arguments: { view: 'summary' },
    });
    const sys = getStructured(sysRes, 'hestia_host_systemd_inspect');
    assert(typeof sys.ok === 'boolean', `${mode}: systemd_inspect ok must be boolean`);
    if (sys.ok) {
      assert(Array.isArray(sys.units), `${mode}: systemd_inspect units must be array`);
      assert(Array.isArray(sys.failedUnits), `${mode}: systemd_inspect failedUnits must be array`);
      assert(typeof sys.failedCount === 'number' && !Number.isNaN(sys.failedCount), `${mode}: failedCount invalid`);
    }

    // 3. Resources inspect (processes, mounts, disk hotspots)
    const resOut = await client.callTool({
      name: 'hestia_host_resources_inspect',
      arguments: { view: 'all', duRoot: '/var/log', limit: 15 },
    });
    assert(!resOut.isError, `${mode}: hestia_host_resources_inspect failed`);
    const resData = getStructured(resOut, 'hestia_host_resources_inspect');
    assert(resData.ok === true, `${mode}: resources_inspect ok !== true`);
    assert(
      Array.isArray(resData.processesCpu) && resData.processesCpu.length > 0,
      `${mode}: processesCpu must be non-empty`,
    );
    assert(
      Array.isArray(resData.processesMem) && resData.processesMem.length > 0,
      `${mode}: processesMem must be non-empty`,
    );
    for (const proc of [...resData.processesCpu, ...resData.processesMem]) {
      assert(typeof proc.comm === 'string' && proc.comm.length > 0, `${mode}: process missing comm`);
      assert(typeof proc.user === 'string' && proc.user.length > 0, `${mode}: process missing user`);
    }
    assert(Array.isArray(resData.mounts) && resData.mounts.length > 0, `${mode}: mounts must be non-empty`);
    for (const mount of resData.mounts) {
      assert(typeof mount.filesystem === 'string' && mount.filesystem.length > 0, `${mode}: mount missing filesystem`);
      assert(typeof mount.mount === 'string' && mount.mount.length > 0, `${mode}: mount missing mount point`);
    }
    assert(Array.isArray(resData.diskHotspots), `${mode}: diskHotspots must be array`);
    for (const hotspot of resData.diskHotspots) {
      assert(
        typeof hotspot.sizeMb === 'number' && Number.isFinite(hotspot.sizeMb),
        `${mode}: diskHotspot sizeMb invalid`,
      );
      assert(typeof hotspot.path === 'string' && hotspot.path.length > 0, `${mode}: diskHotspot path empty`);
    }

    // 4. Network inspect (interfaces, routes, sockets, resolv)
    const netOut = await client.callTool({
      name: 'hestia_host_network_inspect',
      arguments: { view: 'all' },
    });
    assert(!netOut.isError, `${mode}: hestia_host_network_inspect failed`);
    const netData = getStructured(netOut, 'hestia_host_network_inspect');
    assert(netData.ok === true, `${mode}: network_inspect ok !== true`);
    assert(
      Array.isArray(netData.interfaces) && netData.interfaces.length > 0,
      `${mode}: network interfaces must be non-empty`,
    );
    assert(Array.isArray(netData.routes), `${mode}: network routes must be array`);
    assert(Array.isArray(netData.sockets), `${mode}: network sockets must be array`);
    assert(Array.isArray(netData.resolv), `${mode}: network resolv must be array`);

    // 5. Schedule & APT inspect
    const aptOut = await client.callTool({
      name: 'hestia_host_schedule_and_apt_inspect',
      arguments: { view: 'all' },
    });
    assert(!aptOut.isError, `${mode}: hestia_host_schedule_and_apt_inspect failed`);
    const aptData = getStructured(aptOut, 'hestia_host_schedule_and_apt_inspect');
    assert(aptData.ok === true, `${mode}: schedule_and_apt_inspect ok !== true`);
    assert(Array.isArray(aptData.cronMetadata), `${mode}: cronMetadata must be array`);
    assert(aptData.aptStatus && typeof aptData.aptStatus === 'object', `${mode}: aptStatus missing`);
    assert(
      typeof aptData.aptStatus.pendingCount === 'number' && Number.isFinite(aptData.aptStatus.pendingCount),
      `${mode}: aptStatus.pendingCount invalid`,
    );
    assert(
      typeof aptData.aptStatus.securityCount === 'number' && Number.isFinite(aptData.aptStatus.securityCount),
      `${mode}: aptStatus.securityCount invalid`,
    );
    assert(aptData.rebootState && typeof aptData.rebootState === 'object', `${mode}: rebootState missing`);
    assert(typeof aptData.rebootState.rebootRequired === 'boolean', `${mode}: rebootRequired must be boolean`);

    // 6. HestiaCP command cleanly returns structured error when HestiaCP is not installed
    const usersOut = await client.callTool({
      name: 'hestia_list_users',
      arguments: {},
    });
    assert(usersOut.isError === true, `${mode}: hestia_list_users should fail cleanly without HestiaCP`);
    const usersData = getStructured(usersOut, 'hestia_list_users');
    assert(usersData.ok === false, `${mode}: hestia_list_users ok must be false without HestiaCP`);

    // 7. Operational intelligence tools (gracefully detected and exercised when registered)
    if (toolNames.has('hestia_host_hardening_advisor')) {
      const advOut = await client.callTool({
        name: 'hestia_host_hardening_advisor',
        arguments: {},
      });
      const advData = getStructured(advOut, 'hestia_host_hardening_advisor');
      assert(typeof advData.ok === 'boolean', `${mode}: hardening_advisor ok must be boolean`);
      console.log(`[platform-compat] ${mode}: exercised hestia_host_hardening_advisor (ok=${advData.ok})`);
    }

    if (toolNames.has('hestia_host_access_inventory')) {
      const accOut = await client.callTool({
        name: 'hestia_host_access_inventory',
        arguments: {},
      });
      const accData = getStructured(accOut, 'hestia_host_access_inventory');
      assert(accData.ok === true, `${mode}: access_inventory ok !== true`);
      assert(Array.isArray(accData.users) && accData.users.length > 0, `${mode}: access_inventory users empty`);
      console.log(`[platform-compat] ${mode}: exercised hestia_host_access_inventory (users=${accData.users.length})`);
    }

    if (toolNames.has('hestia_host_tuning_advisor')) {
      const tuneOut = await client.callTool({
        name: 'hestia_host_tuning_advisor',
        arguments: {},
      });
      const tuneData = getStructured(tuneOut, 'hestia_host_tuning_advisor');
      assert(typeof tuneData.ok === 'boolean', `${mode}: tuning_advisor ok must be boolean`);
      console.log(`[platform-compat] ${mode}: exercised hestia_host_tuning_advisor (ok=${tuneData.ok})`);
    }

    // 8. Verify MCP server remains responsive after all probes including negative Hestia check
    const pingCap = await client.callTool({
      name: 'hestia_get_capabilities',
      arguments: {},
    });
    assert(!pingCap.isError, `${mode}: post-check hestia_get_capabilities failed`);

    console.log(
      `[platform-compat] PASS ${mode} mode (${options.distro}): processes=${resData.processesCpu.length}, mounts=${resData.mounts.length}, interfaces=${netData.interfaces.length}`,
    );
  } catch (error) {
    const stderrDump = stderrLines.join('').trim();
    if (stderrDump.length > 0) {
      console.error(`[platform-compat] Server stderr (${mode}):\n${stderrDump}`);
    }
    throw error;
  } finally {
    await client.close().catch(() => undefined);
    await transport.close().catch(() => undefined);
  }
}

async function execSshRoot(options, remoteCommand, stdinContent) {
  const sshArgs = [
    '-o',
    'BatchMode=yes',
    '-o',
    'StrictHostKeyChecking=yes',
    '-o',
    `UserKnownHostsFile=${options.knownHostsPath}`,
    '-i',
    options.keyPath,
    '-p',
    String(options.port),
    '--',
    `${options.directUser}@${options.host}`,
    remoteCommand,
  ];
  return new Promise((resolve, reject) => {
    const child = execFile(
      'ssh',
      sshArgs,
      { maxBuffer: 2 * 1024 * 1024, timeout: 60_000 },
      (error, stdout, stderr) => {
        if (error) {
          const detail = stderr?.trim() || stdout?.trim() || error.message;
          reject(new Error(`SSH root command failed: ${detail}`));
          return;
        }
        resolve({ stdout, stderr });
      },
    );
    if (child.stdin) {
      if (stdinContent !== undefined) {
        child.stdin.write(stdinContent, 'utf8');
      }
      child.stdin.end();
    }
  });
}

async function runStubFixtureChecks(options) {
  console.log(`[platform-compat] Starting controlled stub fixture phase (${options.distro})`);

  const distDir = path.dirname(options.serverEntry);
  const [{ SshHestiaTransport }, { getCommand }, { buildHostMutationCommand }] = await Promise.all([
    import(pathToFileURL(path.join(distDir, 'transport', 'ssh-transport.js')).href),
    import(pathToFileURL(path.join(distDir, 'catalog', 'query.js')).href),
    import(pathToFileURL(path.join(distDir, 'transport', 'ssh', 'host-commands.js')).href),
  ]);

  const vListSysConfigSpec = getCommand('v-list-sys-config');
  const vListUsersSpec = getCommand('v-list-users');
  assert(vListSysConfigSpec, 'stub-fixture: missing v-list-sys-config in catalog');
  assert(vListUsersSpec, 'stub-fixture: missing v-list-users in catalog');

  let fixtureCreated = false;
  let transport;

  try {
    // 1. Install minimal stub /usr/local/hestia/bin scripts and clean toolkit git fixture
    const setupScript = [
      'set -euo pipefail',
      'if [ -e /usr/local/hestia/bin ] || [ -e /usr/local/hestiacp-toolkit ]; then',
      '  echo "FIXTURE_PATH_ALREADY_EXISTS" >&2',
      '  exit 1',
      'fi',
      'mkdir -p /usr/local/hestia/bin /usr/local/hestiacp-toolkit/bin',
      'chmod 0755 /usr/local/hestia /usr/local/hestia/bin /usr/local/hestiacp-toolkit /usr/local/hestiacp-toolkit/bin',
      "cat > /usr/local/hestia/bin/v-list-sys-config <<'EOF_SYS_CFG'",
      '#!/bin/sh',
      'if [ "${1:-}" = "json" ]; then',
      '  printf \'%s\\n\' \'{"config":{"VERSION":"1.10.10","WEB_SYSTEM":"nginx","MAIL_SYSTEM":"exim4","DB_SYSTEM":"mysql"}}\'',
      '  exit 0',
      'fi',
      'printf \'%s\\n\' "VERSION=\'1.10.10\'"',
      'EOF_SYS_CFG',
      "cat > /usr/local/hestia/bin/v-list-users <<'EOF_USERS'",
      '#!/bin/sh',
      'if [ "${1:-}" = "json" ]; then',
      '  printf \'%s\\n\' \'{"admin":{"NAME":"Admin","PACKAGE":"default","WEB_DOMAINS":"0"}}\'',
      '  exit 0',
      'fi',
      'printf \'%s\\n\' "USER PACKAGE"',
      'EOF_USERS',
      'chown root:root /usr/local/hestia/bin/v-list-sys-config /usr/local/hestia/bin/v-list-users',
      'chmod 0755 /usr/local/hestia/bin/v-list-sys-config /usr/local/hestia/bin/v-list-users',
      'cp /usr/local/hestia/bin/v-list-sys-config /usr/local/hestiacp-toolkit/bin/v-list-sys-config',
      'cp /usr/local/hestia/bin/v-list-users /usr/local/hestiacp-toolkit/bin/v-list-users',
      'chmod 0755 /usr/local/hestiacp-toolkit/bin/v-list-sys-config /usr/local/hestiacp-toolkit/bin/v-list-users',
      'git -C /usr/local/hestiacp-toolkit init -q',
      'git -C /usr/local/hestiacp-toolkit config user.email "ci@example.com"',
      'git -C /usr/local/hestiacp-toolkit config user.name "CI"',
      'git -C /usr/local/hestiacp-toolkit remote add origin https://github.com/webxtekstudio/hestiacp-toolkit.git',
      'git -C /usr/local/hestiacp-toolkit add .',
      'git -C /usr/local/hestiacp-toolkit commit -q -m "platform compat stub fixture"',
    ].join('\n');

    await execSshRoot(options, 'bash -euo pipefail -s', setupScript);
    fixtureCreated = true;

    // 2. Emit real doctor --print-sudoers output for hestia-mcp and validate with visudo -cf
    const { stdout: sudoersText } = await execFileAsync(
      process.execPath,
      [options.serverEntry, 'doctor', '--print-sudoers', '--probe', '--user', options.sudoUser],
      {
        env: buildServerEnv(options, 'direct'),
        maxBuffer: 2 * 1024 * 1024,
        timeout: 60_000,
      },
    );
    assert(
      sudoersText.includes('/usr/local/hestia/bin/v-list-sys-config json'),
      'stub-fixture: doctor --print-sudoers missing v-list-sys-config json rule',
    );
    assert(
      sudoersText.includes('/usr/local/hestia/bin/v-list-users json'),
      'stub-fixture: doctor --print-sudoers missing v-list-users json rule',
    );

    const installSudoersCmd = [
      'set -eu',
      'cat > /etc/sudoers.d/hestiacp-mcp',
      'chown root:root /etc/sudoers.d/hestiacp-mcp',
      'chmod 0440 /etc/sudoers.d/hestiacp-mcp',
      'if PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" command -v visudo >/dev/null 2>&1; then PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" visudo -cf /etc/sudoers.d/hestiacp-mcp; else echo "visudo not installed in this distro; skipping visudo -cf check."; fi',
    ].join(' && ');
    const sudoersCheckRes = await execSshRoot(options, installSudoersCmd, sudoersText);
    console.log(`[platform-compat] stub-fixture sudoers check: ${sudoersCheckRes.stdout.trim()}`);

    // 3. Execute stubbed Hestia commands via SshHestiaTransport in sudo mode (sudo -n / sudo-rs)
    transport = new SshHestiaTransport({
      id: 'compat-stub',
      transport: 'ssh',
      host: options.host,
      port: Number(options.port),
      user: options.sudoUser,
      privateKeyPath: options.keyPath,
      knownHostsPath: options.knownHostsPath,
      sshExecMode: 'sudo',
      strictHostKeyChecking: 'yes',
      binDir: '/usr/local/hestia/bin',
      expectedVersion: '1.10.10',
      policy: {
        allowWrite: false,
        allowDestructive: false,
        allowSystem: false,
        allowNonInteractiveConfirm: false,
        allowUnverifiedVersion: true,
        allowInsecureHttp: false,
        timeoutMs: 30_000,
        longRunningTimeoutMs: 300_000,
        maxOutputBytes: 1_048_576,
      },
    });

    const sysCfgResult = await transport.execute({
      targetId: 'compat-stub',
      command: vListSysConfigSpec,
      args: ['json'],
      redactedArgs: ['json'],
      timeoutMs: 30_000,
      maxOutputBytes: 1_048_576,
    });
    assert(sysCfgResult.ok === true, `stub-fixture: sudo v-list-sys-config failed: ${sysCfgResult.stderr}`);
    assert(sysCfgResult.exitCode === 0, `stub-fixture: expected exit 0, got ${sysCfgResult.exitCode}`);
    assert(
      sysCfgResult.parsedJson?.config?.VERSION === '1.10.10',
      'stub-fixture: v-list-sys-config parsedJson.config.VERSION mismatch',
    );

    const usersResult = await transport.execute({
      targetId: 'compat-stub',
      command: vListUsersSpec,
      args: ['json'],
      redactedArgs: ['json'],
      timeoutMs: 30_000,
      maxOutputBytes: 1_048_576,
    });
    assert(usersResult.ok === true, `stub-fixture: sudo v-list-users failed: ${usersResult.stderr}`);
    assert(usersResult.exitCode === 0, `stub-fixture: expected exit 0, got ${usersResult.exitCode}`);
    assert(
      usersResult.parsedJson?.admin?.PACKAGE === 'default',
      'stub-fixture: v-list-users parsedJson.admin.PACKAGE mismatch',
    );

    // 4. Execute generated verify_integrity shell check over bash -euo pipefail
    const verifyMutation = buildHostMutationCommand(
      {
        kind: 'toolkit_manage',
        targetId: 'compat-stub',
        action: 'verify_integrity',
        timeoutMs: 30_000,
        maxOutputBytes: 65_536,
      },
      'direct',
    );
    const verifyRes = await execSshRoot(options, 'bash -euo pipefail -s', verifyMutation.command);
    assert(
      verifyRes.stdout.includes('TOOLKIT_ACTION=verify_integrity'),
      'stub-fixture: verify_integrity missing TOOLKIT_ACTION marker',
    );
    assert(
      verifyRes.stdout.includes('TOOLKIT_ORIGIN=https://github.com/webxtekstudio/hestiacp-toolkit.git'),
      'stub-fixture: verify_integrity missing TOOLKIT_ORIGIN marker',
    );
    assert(
      verifyRes.stdout.includes('MATCH ') &&
        verifyRes.stdout.includes('/usr/local/hestia/bin/v-list-sys-config') &&
        verifyRes.stdout.includes('/usr/local/hestia/bin/v-list-users'),
      'stub-fixture: verify_integrity did not match both stubbed scripts',
    );

    console.log(
      `[platform-compat] PASS stub-fixture phase (${options.distro}): sudo-exec + verify_integrity passed`,
    );
  } finally {
    if (transport) {
      await transport.close().catch(() => undefined);
    }
    if (fixtureCreated) {
      await execSshRoot(
        options,
        'rm -rf /usr/local/hestiacp-toolkit /usr/local/hestia/bin /usr/local/hestia /etc/sudoers.d/hestiacp-mcp',
      ).catch((err) => {
        console.error(`[platform-compat] stub-fixture cleanup warning: ${err.message}`);
      });
    }
  }
}

async function main() {
  const options = parseCliArgs(process.argv.slice(2));
  for (const mode of options.modes) {
    await runModeChecks(options, mode);
  }
  if (options.stubFixture) {
    await runStubFixtureChecks(options);
  }
  console.log(`[platform-compat] All requested modes passed (${options.modes.join(', ')})`);
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exit(1);
});
