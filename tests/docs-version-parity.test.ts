import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { Client, InMemoryTransport } from '@modelcontextprotocol/client';
import { afterEach, describe, expect, it } from 'vitest';
import { getHestiaExitCode } from '../src/catalog/exit-codes.js';
import { VERIFIED_HESTIA_VERSION } from '../src/catalog/query.js';
import type { TargetConfig } from '../src/config/env.js';
import { ACCESS_MODES, type AccessMode } from '../src/config/modes.js';
import { TargetRegistry } from '../src/config/target-registry.js';
import { LONG_RUNNING_TASK_TOOLS } from '../src/protocol/tasks.js';
import { createHestiaMcpServer } from '../src/server.js';
import type {
  ExecutionRequest,
  ExecutionResult,
  HestiaTransport,
} from '../src/transport/types.js';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const ASSETS_DIR = path.join(ROOT_DIR, 'docs', 'assets');

interface PackageJsonShape {
  version: string;
}

interface ServerJsonShape {
  version: string;
  packages?: Array<{
    registryType?: string;
    identifier?: string;
    version?: string;
  }>;
}

function readUtf8(relPath: string): string {
  return readFileSync(path.join(ROOT_DIR, relPath), 'utf8');
}

function createMockSshTransportFactory(): (target: TargetConfig) => HestiaTransport {
  return (target: TargetConfig): HestiaTransport => ({
    kind: target.transport,
    targetId: target.id,
    async detectVersion(): Promise<string | null> {
      return VERIFIED_HESTIA_VERSION;
    },
    async execute(request: ExecutionRequest): Promise<ExecutionResult> {
      return {
        ok: true,
        transport: target.transport,
        targetId: target.id,
        command: request.command.name,
        exitCode: 0,
        exitCodeInfo: getHestiaExitCode(0),
        stdout: '{"status":"ok"}',
        stderr: '',
        truncated: false,
        durationMs: 1,
      };
    },
  });
}

describe('docs, SVGs, and manifest version/count parity', () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      const fn = cleanups.pop();
      if (fn) {
        await fn();
      }
    }
  });

  async function countToolsForMode(
    mode: AccessMode,
    toolsets?: string,
  ): Promise<number> {
    const registry = TargetRegistry.fromEnv({
      HESTIACP_TRANSPORT: 'ssh',
      HESTIACP_SSH_HOST: '203.0.113.50',
      HESTIACP_SSH_USER: 'root',
      HESTIACP_SSH_EXEC_MODE: 'direct',
      HESTIACP_MODE: mode,
      ...(toolsets !== undefined ? { HESTIACP_TOOLSETS: toolsets } : {}),
    });
    const server = createHestiaMcpServer({
      registry,
      transportFactory: createMockSshTransportFactory(),
      serverVersion: 'parity-test',
    });
    const client = new Client({ name: 'parity-client', version: '1.0.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    const listed = await client.listTools();
    return listed.tools.length;
  }

  it('keeps package.json, server.json, and SECURITY.md on the same version while keeping SVGs versionless', () => {
    const pkg = JSON.parse(readUtf8('package.json')) as PackageJsonShape;
    const version = pkg.version;
    expect(version).toMatch(/^\d+\.\d+\.\d+$/);

    const serverJson = JSON.parse(readUtf8('server.json')) as ServerJsonShape;
    expect(serverJson.version).toBe(version);
    const npmPkg = serverJson.packages?.find((p) => p.registryType === 'npm');
    const ociPkg = serverJson.packages?.find((p) => p.registryType === 'oci');
    expect(npmPkg?.version).toBe(version);
    expect(ociPkg?.identifier).toBe(`ghcr.io/webxtekstudio/hestiacp-mcp:${version}`);

    const securityMd = readUtf8('SECURITY.md');
    expect(securityMd).toContain(`(\`v${version}\`)`);

    const svgFiles = readdirSync(ASSETS_DIR)
      .filter((name) => name.endsWith('.svg'))
      .sort();
    expect(svgFiles).toEqual(
      expect.arrayContaining(['architecture-flow.svg', 'modes-flow.svg', 'security-flow.svg']),
    );

    const diagramSvgs = ['architecture-flow.svg', 'modes-flow.svg', 'security-flow.svg'];
    for (const fileName of diagramSvgs) {
      const svgContent = readUtf8(path.join('docs', 'assets', fileName));
      expect(svgContent, `${fileName} must not contain hardcoded package version V${version}`).not.toContain(
        `V${version}`,
      );

      const semverMatches = [...svgContent.matchAll(/(?<!\d\.)\b[vV]?(\d+\.\d+\.\d+)\b(?!\.\d)/g)].map(
        (match) => match[1],
      );
      for (const foundVersion of semverMatches) {
        if (foundVersion === VERIFIED_HESTIA_VERSION) {
          continue;
        }
        expect.fail(`${fileName} must not contain hardcoded package patch version (${foundVersion})`);
      }
    }
  });

  it('keeps documented access-mode tool counts aligned with live server registration', async () => {
    const counts: Record<AccessMode, number> = {
      basic: await countToolsForMode('basic'),
      medium: await countToolsForMode('medium'),
      pro: await countToolsForMode('pro'),
      ultra: await countToolsForMode('ultra'),
    };
    const basicAllCount = await countToolsForMode('basic', 'all');

    expect(counts.basic).toBe(42);
    expect(basicAllCount).toBe(101);
    for (const mode of ACCESS_MODES) {
      expect(counts[mode]).toBeGreaterThan(0);
    }

    const targets = [
      'README.md',
      'SECURITY.md',
      'docs/assets/architecture-flow.svg',
      'docs/assets/modes-flow.svg',
      'docs/assets/security-flow.svg',
    ];

    for (const relPath of targets) {
      const content = readUtf8(relPath);
      for (const mode of ACCESS_MODES) {
        expect(
          content,
          `${relPath} must reflect live ${mode} count (${String(counts[mode])})`,
        ).toContain(String(counts[mode]));
      }
      expect(
        content,
        `${relPath} must reflect full basic (all) count (${String(basicAllCount)})`,
      ).toContain(String(basicAllCount));
    }

    const archSvg = readUtf8('docs/assets/architecture-flow.svg');
    const modesSvg = readUtf8('docs/assets/modes-flow.svg');
    expect(archSvg).toContain(`${String(LONG_RUNNING_TASK_TOOLS.size)} Tasks`);
    expect(modesSvg).toContain(`${String(LONG_RUNNING_TASK_TOOLS.size)} async tasks`);
  });

  it('keeps SVGs, manifests, and top-level docs free of em-dashes and private identifiers', () => {
    const svgFiles = readdirSync(ASSETS_DIR)
      .filter((name) => name.endsWith('.svg'))
      .map((name) => path.join('docs', 'assets', name));
    const filesToCheck = ['README.md', 'SECURITY.md', 'server.json', ...svgFiles];
    const forbiddenPrivatePattern = /webxtek-scripts|\bargos\b|188\.245|x078/i;

    for (const relPath of filesToCheck) {
      const content = readUtf8(relPath);
      expect(content.includes('\u2014'), `${relPath} must not contain em-dash`).toBe(false);
      expect(
        forbiddenPrivatePattern.test(content),
        `${relPath} must not leak private server strings`,
      ).toBe(false);
    }
  });
});
