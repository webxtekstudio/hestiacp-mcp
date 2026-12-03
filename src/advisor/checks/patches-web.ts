import { VERIFIED_HESTIA_VERSION } from '../../catalog/query.js';
import type { PlatformProfile } from '../../platform/profile.js';
import { redactText } from '../../security/redact.js';
import {
  parseKeyValueLines,
  parseOptionalInt,
} from '../../tools/serverops/parsers.js';
import { parsePhpFpmPoolsSection } from '../../transport/ssh/advisor-probes.js';
import type { AdvisorCheckEvaluation } from '../types.js';

const SECONDS_PER_DAY = 86_400;
const APT_STALE_DAYS = 7;
const REQUIRED_PHP_DISABLED_FUNCTIONS = [
  'exec',
  'passthru',
  'shell_exec',
  'system',
  'proc_open',
  'popen',
] as const;

function classifyRebootPackages(pkgs: readonly string[]): {
  readonly kind: 'kernel' | 'library_or_service' | 'unknown';
  readonly summary: string;
} {
  const clean = pkgs.map((p) => p.trim()).filter((p) => p.length > 0);
  if (clean.length === 0) {
    return { kind: 'unknown', summary: 'no package list recorded' };
  }
  const hasKernel = clean.some((p) => /^linux-(?:image|headers|modules)/i.test(p));
  if (hasKernel) {
    return {
      kind: 'kernel',
      summary: `kernel reboot required (${clean.slice(0, 6).join(', ')})`,
    };
  }
  return {
    kind: 'library_or_service',
    summary: `library/service reboot required (${clean.slice(0, 6).join(', ')})`,
  };
}

/**
 * Evaluates patch management checks (`HX-PATCH-001`..`HX-PATCH-006`) including
 * kernel vs libc reboot differentiation, APT list staleness (>7d), and HestiaCP version drift.
 */
export function evaluatePatchChecks(
  sections: Readonly<Record<string, readonly string[]>>,
  profile: PlatformProfile,
  options: {
    readonly expectedVersion?: string;
    readonly detectedVersion?: string | null;
    readonly nowEpochSeconds?: number;
  } = {},
  secrets: readonly string[] = [],
): readonly AdvisorCheckEvaluation[] {
  const evals: AdvisorCheckEvaluation[] = [];

  // HX-PATCH-001: unattended-upgrades enabled (20auto-upgrades)
  const autoUpgradesLines = (sections['AUTO_UPGRADES'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  if (sections['AUTO_UPGRADES'] === undefined) {
    evals.push({
      id: 'HX-PATCH-001',
      status: 'skip',
      evidence: {
        command: 'cat /etc/apt/apt.conf.d/20auto-upgrades',
        actual: '20auto-upgrades not probed',
        expected: 'Update-Package-Lists "1" and Unattended-Upgrade "1"',
      },
    });
  } else if (autoUpgradesLines.some((l) => l.includes('AUTO_UPGRADES_ABSENT'))) {
    evals.push({
      id: 'HX-PATCH-001',
      status: 'fail',
      evidence: {
        command: 'cat /etc/apt/apt.conf.d/20auto-upgrades',
        actual: '/etc/apt/apt.conf.d/20auto-upgrades absent',
        expected: 'Update-Package-Lists "1" and Unattended-Upgrade "1"',
      },
    });
  } else {
    const joined = autoUpgradesLines.join('\n');
    const hasUpdateLists = /APT::Periodic::Update-Package-Lists\s+"1"/i.test(joined);
    const hasUnattended = /APT::Periodic::Unattended-Upgrade\s+"1"/i.test(joined);
    evals.push({
      id: 'HX-PATCH-001',
      status: hasUpdateLists && hasUnattended ? 'pass' : 'fail',
      evidence: {
        command: 'cat /etc/apt/apt.conf.d/20auto-upgrades',
        actual: `Update-Package-Lists=${String(hasUpdateLists)}, Unattended-Upgrade=${String(hasUnattended)}`,
        expected: 'Update-Package-Lists=true, Unattended-Upgrade=true',
      },
    });
  }

  // HX-PATCH-002: Pending APT security upgrades
  const aptKv = parseKeyValueLines(sections['APT_UPGRADES'] ?? sections['APT'] ?? [], secrets);
  const aptPending = parseOptionalInt(aptKv['pending']);
  const aptSecurity = parseOptionalInt(aptKv['security']);
  if (aptSecurity === null) {
    evals.push({
      id: 'HX-PATCH-002',
      status: 'skip',
      evidence: {
        command: 'apt-get -s upgrade',
        actual: 'APT simulation output unavailable',
        expected: '0 pending security upgrades',
      },
    });
  } else {
    evals.push({
      id: 'HX-PATCH-002',
      status: aptSecurity === 0 ? 'pass' : 'fail',
      ...(aptSecurity >= 10 ? { severityOverride: 'critical' } : {}),
      evidence: {
        command: 'apt-get -s upgrade',
        actual: `security=${aptSecurity}, pending=${String(aptPending ?? 0)}`,
        expected: 'security=0',
      },
    });
  }

  // HX-PATCH-003: Reboot required (distinguish kernel vs libc/service reboot)
  const rebootLines = (sections['REBOOT'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  if (rebootLines.length === 0) {
    evals.push({
      id: 'HX-PATCH-003',
      status: 'skip',
      evidence: {
        command: '/var/run/reboot-required',
        actual: 'Reboot state unavailable',
        expected: 'REBOOT_REQUIRED=no',
      },
    });
  } else {
    const rebootReq = rebootLines.some((l) => l.includes('REBOOT_REQUIRED=yes'));
    if (!rebootReq) {
      evals.push({
        id: 'HX-PATCH-003',
        status: 'pass',
        evidence: {
          command: '/var/run/reboot-required',
          actual: 'REBOOT_REQUIRED=no',
          expected: 'REBOOT_REQUIRED=no',
        },
      });
    } else {
      const pkgs = rebootLines.filter((l) => !l.startsWith('REBOOT_REQUIRED='));
      const classified = classifyRebootPackages(pkgs);
      evals.push({
        id: 'HX-PATCH-003',
        status: 'fail',
        severityOverride: classified.kind === 'kernel' ? 'medium' : 'low',
        evidence: {
          command: '/var/run/reboot-required + /var/run/reboot-required.pkgs',
          actual: `REBOOT_REQUIRED=yes (${classified.summary})`,
          expected: 'REBOOT_REQUIRED=no',
        },
        notes:
          classified.kind === 'kernel'
            ? 'Kernel package update pending reboot to load new kernel image.'
            : 'Core library or service update pending reboot (non-kernel).',
      });
    }
  }

  // HX-PATCH-004: 99-keep-custom-configs / Dpkg::Options hook
  if (sections['KEEP_CONFIGS'] === undefined) {
    evals.push({
      id: 'HX-PATCH-004',
      status: 'skip',
      evidence: {
        command: 'grep -rlE "force-confdef|force-confold" /etc/apt/apt.conf.d/',
        actual: 'APT conf hook not probed',
        expected: 'Dpkg::Options force-confdef/force-confold configured',
      },
    });
  } else {
    const hookFiles = (sections['KEEP_CONFIGS'] ?? [])
      .map((l) => redactText(l.trim(), secrets))
      .filter((l) => l.startsWith('/'));
    evals.push({
      id: 'HX-PATCH-004',
      status: hookFiles.length > 0 ? 'pass' : 'fail',
      evidence: {
        command: 'grep -rlE "force-confdef|force-confold" /etc/apt/apt.conf.d/',
        actual:
          hookFiles.length > 0
            ? `Configured in: ${hookFiles.join(', ')}`
            : 'No force-confdef/force-confold hook found in /etc/apt/apt.conf.d/',
        expected: '/etc/apt/apt.conf.d/99-keep-custom-configs present',
      },
    });
  }

  // HX-PATCH-005: APT package list freshness (> 7 days)
  const freshKv = parseKeyValueLines(sections['APT_FRESHNESS'] ?? [], secrets);
  const newestMtime = parseOptionalInt(freshKv['NEWEST_MTIME']);
  const probeNow = parseOptionalInt(freshKv['NOW']);
  if (sections['APT_FRESHNESS'] === undefined) {
    evals.push({
      id: 'HX-PATCH-005',
      status: 'skip',
      evidence: {
        command: 'stat /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/*',
        actual: 'APT freshness not probed',
        expected: 'APT lists updated <= 7 days ago',
      },
    });
  } else {
    const nowSec =
      options.nowEpochSeconds ??
      (probeNow !== null && probeNow > 0 ? probeNow : Math.floor(Date.now() / 1000));
    if (newestMtime === null || newestMtime <= 0) {
      evals.push({
        id: 'HX-PATCH-005',
        status: 'fail',
        evidence: {
          command: 'stat /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/*',
          actual: 'No APT package list timestamps found (stale/empty)',
          expected: 'Updated within last 7 days',
        },
        notes: 'Run hestia_host_maintenance_cleanup with action="refresh_package_lists" to refresh indexes.',
      });
    } else {
      const ageDays = Number(((Math.max(0, nowSec - newestMtime)) / SECONDS_PER_DAY).toFixed(2));
      const stale = ageDays > APT_STALE_DAYS;
      evals.push({
        id: 'HX-PATCH-005',
        status: stale ? 'fail' : 'pass',
        evidence: {
          command: 'stat /var/lib/apt/periodic/update-success-stamp /var/lib/apt/lists/*',
          actual: `aptListAgeDays=${ageDays}`,
          expected: `<= ${APT_STALE_DAYS} days`,
        },
        ...(stale
          ? {
              notes:
                'APT lists are older than 7 days; advise running hestia_host_maintenance_cleanup with action="refresh_package_lists".',
            }
          : {}),
      });
    }
  }

  // HX-PATCH-006: HestiaCP version vs VERIFIED_HESTIA_VERSION (gracefully skip if absent)
  const verText = (sections['HESTIA_VERSION'] ?? sections['VERSION'] ?? []).join('\n');
  const verMatch = verText.match(/VERSION=['"]?([0-9]+\.[0-9]+\.[0-9]+[a-zA-Z0-9._-]*)['"]?/);
  const actualVersion = verMatch?.[1] ?? options.detectedVersion ?? null;
  const expectedVer = options.expectedVersion ?? VERIFIED_HESTIA_VERSION;

  if (!profile.hestiaStack.installed && !actualVersion) {
    evals.push({
      id: 'HX-PATCH-006',
      status: 'skip',
      evidence: {
        command: '/usr/local/hestia/conf/hestia.conf',
        actual: 'HestiaCP not installed',
        expected: expectedVer,
      },
      notes: 'HestiaCP is not installed on this target; version check skipped.',
    });
  } else if (!actualVersion) {
    evals.push({
      id: 'HX-PATCH-006',
      status: 'skip',
      evidence: {
        command: '/usr/local/hestia/conf/hestia.conf',
        actual: 'HestiaCP version could not be determined',
        expected: expectedVer,
      },
    });
  } else {
    const matches = actualVersion === VERIFIED_HESTIA_VERSION && actualVersion === expectedVer;
    evals.push({
      id: 'HX-PATCH-006',
      status: matches ? 'pass' : 'fail',
      evidence: {
        command: '/usr/local/hestia/conf/hestia.conf (VERSION)',
        actual: actualVersion,
        expected: `${VERIFIED_HESTIA_VERSION} (target expected: ${expectedVer})`,
      },
    });
  }

  return evals;
}

/**
 * Evaluates web stack hardening checks (`HX-WEB-001`..`HX-WEB-006`) including correlated
 * PHP-FPM `open_basedir` tenant pool risk and metadata-only WordPress `xmlrpc.php` coverage.
 */
export function evaluateWebChecks(
  sections: Readonly<Record<string, readonly string[]>>,
  profile: PlatformProfile,
  secrets: readonly string[] = [],
): readonly AdvisorCheckEvaluation[] {
  const evals: AdvisorCheckEvaluation[] = [];

  const nginxLines = (sections['NGINX_CFG'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  const nginxAbsent =
    sections['NGINX_CFG'] === undefined ||
    nginxLines.some((l) => l.includes('NGINX_ABSENT')) ||
    (!profile.binaries['nginx'] && nginxLines.length === 0);

  if (nginxAbsent) {
    for (const id of ['HX-WEB-001', 'HX-WEB-002', 'HX-WEB-003'] as const) {
      evals.push({
        id,
        status: 'skip',
        evidence: {
          command: '/etc/nginx/nginx.conf',
          actual: 'Nginx not installed',
          expected: 'Evaluated when Nginx is installed',
        },
      });
    }
  } else {
    // HX-WEB-001: server_tokens off
    const serverTokensLines = nginxLines.filter((l) => /^server_tokens\s+/i.test(l));
    const tokensOff = serverTokensLines.some((l) => /\boff\b/i.test(l));
    const tokensOn = serverTokensLines.some((l) => /\bon\b/i.test(l));
    evals.push({
      id: 'HX-WEB-001',
      status: tokensOff && !tokensOn ? 'pass' : 'fail',
      evidence: {
        command: 'grep server_tokens /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf',
        actual:
          serverTokensLines.length > 0 ? serverTokensLines.join('; ') : 'server_tokens not set (defaults to on)',
        expected: 'server_tokens off;',
      },
    });

    // HX-WEB-002: TLS 1.0 / 1.1 disabled
    const tlsLines = nginxLines.filter((l) => /^ssl_protocols\s+/i.test(l));
    if (tlsLines.length === 0) {
      evals.push({
        id: 'HX-WEB-002',
        status: 'skip',
        evidence: {
          command: 'grep ssl_protocols /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf',
          actual: 'No ssl_protocols directive found in top-level Nginx configs',
          expected: 'TLSv1.2 TLSv1.3 only',
        },
      });
    } else {
      const legacyMatches = tlsLines.filter((l) => /\bTLSv1(?:\.0|\.1)?(?=\s|;|$)/i.test(l));
      evals.push({
        id: 'HX-WEB-002',
        status: legacyMatches.length === 0 ? 'pass' : 'fail',
        evidence: {
          command: 'grep ssl_protocols /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf',
          actual: tlsLines.join('; '),
          expected: 'Only TLSv1.2 and TLSv1.3 enabled (no TLSv1 or TLSv1.1)',
        },
      });
    }

    // HX-WEB-003: limit_req_zone presence
    const limitReqLines = nginxLines.filter((l) => /^limit_req_zone\s+/i.test(l));
    evals.push({
      id: 'HX-WEB-003',
      status: limitReqLines.length > 0 ? 'pass' : 'fail',
      evidence: {
        command: 'grep limit_req_zone /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf',
        actual:
          limitReqLines.length > 0
            ? `${limitReqLines.length} limit_req_zone directive(s) found`
            : 'No limit_req_zone directive found',
        expected: '>= 1 limit_req_zone directive configured',
      },
    });
  }

  // HX-WEB-004: PHP-FPM open_basedir per pool (correlated with tenant/pool count)
  const pools = parsePhpFpmPoolsSection(sections['PHP_POOLS'] ?? [], secrets);
  if (pools.length === 0) {
    evals.push({
      id: 'HX-WEB-004',
      status: 'skip',
      evidence: {
        command: '/etc/php/*/fpm/pool.d/*.conf',
        actual: 'No PHP-FPM pools detected',
        expected: 'open_basedir configured per tenant pool',
      },
    });
  } else {
    const missingPools = pools.filter((p) => !p.hasOpenBasedir);
    const userCounts = new Map<string, number>();
    for (const pool of pools) {
      const u = pool.user ?? 'unknown';
      userCounts.set(u, (userCounts.get(u) ?? 0) + 1);
    }
    const sharedUsers = [...userCounts.entries()]
      .filter(([, count]) => count > 1)
      .map(([user, count]) => `${user}(${count})`);
    const distinctUsers = userCounts.size;
    const multiTenantRisk = missingPools.length > 1 || sharedUsers.length > 0;

    if (missingPools.length === 0) {
      evals.push({
        id: 'HX-WEB-004',
        status: 'pass',
        evidence: {
          command: '/etc/php/*/fpm/pool.d/*.conf',
          actual: `All ${pools.length} PHP-FPM pool(s) across ${distinctUsers} user(s) enforce open_basedir`,
          expected: 'open_basedir defined in every PHP-FPM pool',
        },
      });
    } else {
      evals.push({
        id: 'HX-WEB-004',
        status: 'fail',
        severityOverride: multiTenantRisk ? 'critical' : 'high',
        exposureOverride: multiTenantRisk ? 3 : 2,
        evidence: {
          command: '/etc/php/*/fpm/pool.d/*.conf',
          actual: `${missingPools.length}/${pools.length} pool(s) lack open_basedir (${missingPools
            .map((p) => `${p.poolName}[user=${p.user ?? 'unknown'}]`)
            .slice(0, 8)
            .join(', ')}); sharedUsers=${sharedUsers.join(', ') || 'none'}`,
          expected: 'Per-tenant open_basedir configured in all pools',
        },
        ...(multiTenantRisk
          ? {
              notes: `Correlated multi-tenant risk: ${pools.length} pools / ${distinctUsers} distinct user(s)${sharedUsers.length > 0 ? ` with shared pool user(s) ${sharedUsers.join(', ')}` : ''} lacking open_basedir isolation.`,
            }
          : {}),
      });
    }
  }

  // HX-WEB-005: PHP disable_functions
  const iniLines = (sections['PHP_INI'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  if (iniLines.length === 0) {
    evals.push({
      id: 'HX-WEB-005',
      status: 'skip',
      evidence: {
        command: 'grep disable_functions /etc/php/*/fpm/php.ini',
        actual: 'No PHP-FPM php.ini files detected',
        expected: `disable_functions includes ${REQUIRED_PHP_DISABLED_FUNCTIONS.join(', ')}`,
      },
    });
  } else {
    const missingByIni: string[] = [];
    for (const line of iniLines) {
      const colonIdx = line.indexOf(':');
      const fileName = colonIdx > 0 ? line.slice(0, colonIdx) : 'php.ini';
      const eqIdx = line.indexOf('=', Math.max(0, colonIdx));
      const val = eqIdx >= 0 ? line.slice(eqIdx + 1) : '';
      const disabled = new Set(
        val
          .split(',')
          .map((fn) => fn.trim().toLowerCase())
          .filter((fn) => fn.length > 0),
      );
      const missing = REQUIRED_PHP_DISABLED_FUNCTIONS.filter((fn) => !disabled.has(fn));
      if (missing.length > 0) {
        missingByIni.push(`${fileName} missing [${missing.join(',')}]`);
      }
    }
    evals.push({
      id: 'HX-WEB-005',
      status: missingByIni.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'grep disable_functions /etc/php/*/fpm/php.ini',
        actual:
          missingByIni.length === 0
            ? `All ${iniLines.length} PHP-FPM php.ini file(s) disable dangerous execution functions`
            : missingByIni.slice(0, 6).join('; '),
        expected: `disable_functions covers ${REQUIRED_PHP_DISABLED_FUNCTIONS.join(', ')}`,
      },
    });
  }

  // HX-WEB-006: WordPress xmlrpc.php Nginx block coverage (metadata-only path matching)
  const wpConfigs = (sections['WP_DOCROOTS'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.startsWith('/'));
  if (wpConfigs.length === 0) {
    evals.push({
      id: 'HX-WEB-006',
      status: 'skip',
      evidence: {
        command: 'find /home/*/web/*/public_html -maxdepth 2 -name wp-config.php',
        actual: '0 accessible WordPress docroots detected',
        expected: 'xmlrpc.php Nginx block configured per WordPress domain',
      },
    });
  } else {
    const xmlrpcBlockFiles = (sections['WP_XMLRPC_BLOCKS'] ?? [])
      .map((l) => redactText(l.trim(), secrets))
      .filter((l) => l.startsWith('/'));
    const hasGlobalBlock = xmlrpcBlockFiles.some((f) => f.startsWith('/etc/nginx/conf.d/'));
    const wpDomains = wpConfigs.map((p) => {
      const m = p.match(/^\/home\/([^/]+)\/web\/([^/]+)\//);
      return m?.[1] && m[2] ? `${m[1]}/${m[2]}` : p;
    });
    const uniqueDomains = [...new Set(wpDomains)];

    const uncovered = hasGlobalBlock
      ? []
      : uniqueDomains.filter((ud) => {
          const [user, dom] = ud.split('/');
          return !xmlrpcBlockFiles.some(
            (bf) => bf.includes(`/home/${user}/conf/web/${dom}/`) || bf.includes(`/${dom}.`),
          );
        });

    evals.push({
      id: 'HX-WEB-006',
      status: uncovered.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'find wp-config.php + grep -rl xmlrpc.php nginx configs',
        actual:
          uncovered.length === 0
            ? `${uniqueDomains.length} WordPress docroot(s) covered (${hasGlobalBlock ? 'global conf.d rule' : `${xmlrpcBlockFiles.length} config file(s)`})`
            : `${uncovered.length}/${uniqueDomains.length} WordPress docroot(s) lack xmlrpc.php Nginx block: ${uncovered.slice(0, 8).join(', ')}`,
        expected: 'All WordPress docroots protected by Nginx xmlrpc.php block',
      },
    });
  }

  return evals;
}
