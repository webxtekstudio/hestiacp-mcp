/* global console, process */

import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/client';
import { StdioClientTransport } from '@modelcontextprotocol/client/stdio';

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
        'Usage: node scripts/run-platform-compat.mjs --key <path> --known-hosts <path> [--host 127.0.0.1] [--port 2222] [--direct-user root] [--sudo-user hestia-mcp] [--modes direct,sudo] [--toolsets ops] [--distro label]',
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

async function main() {
  const options = parseCliArgs(process.argv.slice(2));
  for (const mode of options.modes) {
    await runModeChecks(options, mode);
  }
  console.log(`[platform-compat] All requested modes passed (${options.modes.join(', ')})`);
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exit(1);
});
