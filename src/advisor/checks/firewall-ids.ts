import type { PlatformProfile } from '../../platform/profile.js';
import { redactText } from '../../security/redact.js';
import {
  INTERNAL_SENSITIVE_PORTS,
  parseSocketsList,
} from '../../tools/serverops/parsers.js';
import {
  FORBIDDEN_JSON_KEYS,
  hasIpv6FirewallGuard,
  safeJsonParse,
} from '../../tools/shared.js';
import {
  parseAdvisorCrowdsecSection,
  parseAdvisorFail2banSection,
} from '../../transport/ssh/advisor-probes.js';
import type { AdvisorCheckEvaluation } from '../types.js';

function isWildcardAddress(addr: string): boolean {
  return addr === '0.0.0.0' || addr === '[::]' || addr === '::' || addr === '*';
}

function isIpv6WildcardAddress(addr: string): boolean {
  return addr === '[::]' || addr === '::';
}

function ruleCoversPort8083(rawPort: string): boolean {
  const trimmed = rawPort.trim();
  if (!trimmed) return false;
  for (const part of trimmed.split(',')) {
    const token = part.trim();
    if (token === '8083') return true;
    const rangeMatch = token.match(/^(\d+)[-:](\d+)$/);
    if (rangeMatch?.[1] && rangeMatch[2]) {
      const start = Number.parseInt(rangeMatch[1], 10);
      const end = Number.parseInt(rangeMatch[2], 10);
      if (8083 >= start && 8083 <= end) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Evaluates firewall and IDS checks (`HX-FW-001`..`HX-FW-006`) with IPv6 exposure
 * correlation, panel port 8083 policy, Fail2Ban desync detection, and CrowdSec status.
 */
export function evaluateFirewallChecks(
  sections: Readonly<Record<string, readonly string[]>>,
  profile: PlatformProfile,
  secrets: readonly string[] = [],
): readonly AdvisorCheckEvaluation[] {
  const evals: AdvisorCheckEvaluation[] = [];
  const sockets = parseSocketsList(sections['SOCKETS'] ?? [], secrets);

  // Determine IPv6 global address from profile OR probe IPV6_ADDR section
  const ipv6AddrLines = sections['IPV6_ADDR'] ?? [];
  const hasGlobalIpv6 =
    profile.ipv6.globalAddress ||
    ipv6AddrLines.some((line) => /\binet6\s+/i.test(line));
  const ipv6GuardLines = sections['IPV6_GUARD'] ?? [];
  const hasIpv6Guard = hasIpv6FirewallGuard(ipv6GuardLines, secrets);
  const ipv6WildcardListeners = sockets.filter((s) => isIpv6WildcardAddress(s.localAddress));

  // HX-FW-001: IPv4/IPv6 firewall parity (correlated)
  if (hasIpv6Guard) {
    evals.push({
      id: 'HX-FW-001',
      status: 'pass',
      evidence: {
        command: 'ip6tables -S INPUT / nft list tables ip6 + ip -6 addr + ss -tuln',
        actual: `IPv6 guard active (globalIpv6=${String(hasGlobalIpv6)}, ipv6WildcardListeners=${ipv6WildcardListeners.length})`,
        expected: 'Active IPv6 firewall policy when global IPv6 is present',
      },
    });
  } else if (hasGlobalIpv6 && ipv6WildcardListeners.length > 0) {
    const samplePorts = [...new Set(ipv6WildcardListeners.map((s) => s.port))].slice(0, 8);
    evals.push({
      id: 'HX-FW-001',
      status: 'fail',
      severityOverride: 'critical',
      exposureOverride: 3,
      evidence: {
        command: 'ip -6 addr show scope global + ss -tuln + ip6tables/nft',
        actual: `Global IPv6 active + ${ipv6WildcardListeners.length} wildcard :: listener(s) (ports: ${samplePorts.join(', ')}) with NO ip6 firewall rules`,
        expected: 'Active ip6tables/nftables IPv6 policy mirroring IPv4 rules',
      },
      notes: 'Correlated critical exposure: reachable global IPv6 address + :: listeners + no IPv6 firewall policy.',
    });
  } else if (hasGlobalIpv6) {
    evals.push({
      id: 'HX-FW-001',
      status: 'fail',
      severityOverride: 'high',
      exposureOverride: 2,
      evidence: {
        command: 'ip -6 addr show scope global + ip6tables/nft',
        actual: 'Global IPv6 active with no ip6 firewall policy detected',
        expected: 'Active ip6tables/nftables IPv6 policy',
      },
    });
  } else {
    evals.push({
      id: 'HX-FW-001',
      status: 'fail',
      severityOverride: 'info',
      exposureOverride: 1,
      evidence: {
        command: 'ip -6 addr show scope global + ip6tables/nft',
        actual: 'No global IPv6 address detected; ip6 firewall policy absent',
        expected: 'IPv6 firewall policy configured if IPv6 is enabled later',
      },
      notes: 'Downgraded to info because no global IPv6 address is currently assigned.',
    });
  }

  // HX-FW-002: Sensitive internal ports exposed on wildcard
  if (sections['SOCKETS'] === undefined) {
    evals.push({
      id: 'HX-FW-002',
      status: 'skip',
      evidence: {
        command: 'ss -tuln',
        actual: 'Socket data unavailable',
        expected: 'Internal DB/cache ports bound to loopback only',
      },
    });
  } else {
    const exposed = sockets.filter(
      (s) => isWildcardAddress(s.localAddress) && INTERNAL_SENSITIVE_PORTS.has(s.port),
    );
    evals.push({
      id: 'HX-FW-002',
      status: exposed.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'ss -tuln',
        actual:
          exposed.length === 0
            ? `0 exposed internal ports (${sockets.length} listening socket(s) checked)`
            : exposed.map((s) => `${s.proto} ${s.localAddress}:${s.port}`).join(', '),
        expected: 'Ports 3306, 5432, 6379, 11211, 9200, 8099 bound to 127.0.0.1/::1 only',
      },
    });
  }

  // HX-FW-003: Panel :8083 firewall restriction
  const hestiaFwRaw = (sections['HESTIA_FW'] ?? []).join('\n').trim();
  if (!profile.hestiaStack.installed || hestiaFwRaw.includes('HESTIA_NOT_INSTALLED')) {
    evals.push({
      id: 'HX-FW-003',
      status: 'skip',
      evidence: {
        command: 'v-list-firewall json',
        actual: 'HestiaCP not installed',
        expected: 'Panel port 8083 restricted when HestiaCP is installed',
      },
    });
  } else if (!hestiaFwRaw || hestiaFwRaw.includes('FW_UNAVAILABLE')) {
    evals.push({
      id: 'HX-FW-003',
      status: 'skip',
      evidence: {
        command: 'v-list-firewall json',
        actual: 'HestiaCP firewall rules unavailable',
        expected: 'Panel port 8083 restricted to trusted CIDRs',
      },
    });
  } else {
    const parsedFw = safeJsonParse(hestiaFwRaw);
    if (parsedFw && typeof parsedFw === 'object' && !Array.isArray(parsedFw)) {
      const rules = Object.entries(parsedFw as Record<string, unknown>)
        .filter(([k, v]) => !FORBIDDEN_JSON_KEYS.has(k) && v && typeof v === 'object')
        .map(([, v]) => v as Record<string, unknown>);

      const port8083Rules = rules.filter(
        (r) =>
          String(r['SUSPENDED'] ?? 'no').toLowerCase() !== 'yes' &&
          ruleCoversPort8083(String(r['PORT'] ?? '')),
      );
      const openWorld8083 = port8083Rules.filter((r) => {
        const action = String(r['ACTION'] ?? '').toUpperCase();
        const ip = String(r['IP'] ?? '').trim();
        return action === 'ACCEPT' && (ip === '0.0.0.0/0' || ip === '::/0' || ip === '*');
      });

      if (openWorld8083.length > 0) {
        evals.push({
          id: 'HX-FW-003',
          status: 'fail',
          evidence: {
            command: 'v-list-firewall json',
            actual: `Port 8083 has ${openWorld8083.length} active ACCEPT rule(s) open to 0.0.0.0/0 or ::/0`,
            expected: 'Port 8083 ACCEPT restricted to specific admin/VPN IPs or CIDRs',
          },
          lockoutWarning:
            'Do not drop port 8083 for 0.0.0.0/0 until an explicit ACCEPT rule for your admin IP/VPN is active.',
        });
      } else {
        evals.push({
          id: 'HX-FW-003',
          status: 'pass',
          evidence: {
            command: 'v-list-firewall json',
            actual:
              port8083Rules.length > 0
                ? `${port8083Rules.length} restricted/filtered rule(s) covering port 8083`
                : 'No unrestricted 0.0.0.0/0 ACCEPT rule for port 8083',
            expected: 'Port 8083 restricted from public 0.0.0.0/0 access',
          },
        });
      }
    } else {
      evals.push({
        id: 'HX-FW-003',
        status: 'skip',
        evidence: {
          command: 'v-list-firewall json',
          actual: 'Could not parse firewall rule JSON',
          expected: 'Port 8083 restricted',
        },
      });
    }
  }

  // HX-FW-004: Essential Fail2Ban jails
  const f2b = parseAdvisorFail2banSection(sections['FAIL2BAN'] ?? [], secrets);
  if (sections['FAIL2BAN'] === undefined) {
    evals.push({
      id: 'HX-FW-004',
      status: 'skip',
      evidence: {
        command: 'fail2ban-client status',
        actual: 'Fail2Ban section not probed',
        expected: 'Essential jails active (sshd, recidive, web)',
      },
    });
  } else if (!f2b.available) {
    evals.push({
      id: 'HX-FW-004',
      status: 'fail',
      severityOverride: 'high',
      evidence: {
        command: 'fail2ban-client status',
        actual: 'FAIL2BAN_UNAVAILABLE',
        expected: 'Fail2Ban active with sshd, recidive, and web jails',
      },
    });
  } else {
    const jailSet = new Set(f2b.jails.map((j) => j.toLowerCase()));
    const hasSshJail = jailSet.has('sshd') || jailSet.has('ssh-iptables');
    const hasRecidive = jailSet.has('recidive');
    const hasWebJail =
      !profile.hestiaStack.installed ||
      [...jailSet].some(
        (j) =>
          j.includes('hestia') ||
          j.includes('nginx') ||
          j.includes('apache') ||
          j.includes('wordpress') ||
          j.includes('wp'),
      );

    const missing: string[] = [];
    if (!hasSshJail) missing.push('sshd/ssh-iptables');
    if (!hasRecidive) missing.push('recidive');
    if (!hasWebJail) missing.push('web/hestia-iptables');

    evals.push({
      id: 'HX-FW-004',
      status: missing.length === 0 ? 'pass' : 'fail',
      ...(missing.length > 0 && !hasSshJail
        ? { severityOverride: 'high' }
        : missing.length > 0
          ? { severityOverride: 'medium' }
          : {}),
      evidence: {
        command: 'fail2ban-client status',
        actual:
          missing.length === 0
            ? `Active jails (${f2b.jails.length}): ${f2b.jails.join(', ')}`
            : `Active jails (${f2b.jails.join(', ') || 'none'}); missing: ${missing.join(', ')}`,
        expected: 'sshd/ssh-iptables, recidive, and web jails active',
      },
    });
  }

  // HX-FW-005: Fail2Ban <-> iptables/nftables ban desync
  const fwChainLines = (sections['FW_BAN_CHAINS'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  if (!f2b.available || fwChainLines.length === 0 || fwChainLines.some((l) => l.includes('FW_CHAINS_UNREADABLE'))) {
    evals.push({
      id: 'HX-FW-005',
      status: 'skip',
      evidence: {
        command: 'fail2ban-client status <jail> vs iptables/nft',
        actual: !f2b.available ? 'Fail2Ban unavailable' : 'Firewall ban chains unreadable in current mode',
        expected: 'Fail2Ban active ban counts reflected in firewall rules',
      },
    });
  } else {
    const f2bTotalBanned = Object.values(f2b.jailCounts).reduce<number>(
      (acc, val) => acc + (typeof val === 'number' && val > 0 ? val : 0),
      0,
    );
    const numericLine = fwChainLines.find((l) => /^\d+$/.test(l));
    const fwRuleCount = numericLine ? Number.parseInt(numericLine, 10) : 0;

    // Also include Hestia firewall bans if available
    let hestiaBanCount = 0;
    const hestiaBansRaw = (sections['HESTIA_BANS'] ?? []).join('\n').trim();
    const parsedBans = safeJsonParse(hestiaBansRaw);
    if (parsedBans && typeof parsedBans === 'object' && !Array.isArray(parsedBans)) {
      hestiaBanCount = Object.keys(parsedBans as Record<string, unknown>).filter(
        (k) => !FORBIDDEN_JSON_KEYS.has(k),
      ).length;
    }
    const effectiveFwCount = Math.max(fwRuleCount, hestiaBanCount);
    const desynced = f2bTotalBanned > 0 && effectiveFwCount === 0;

    evals.push({
      id: 'HX-FW-005',
      status: desynced ? 'fail' : 'pass',
      evidence: {
        command: 'fail2ban-client status <jail> vs iptables/nft/v-list-firewall-ban',
        actual: `fail2banTotalBanned=${f2bTotalBanned}, firewallBanRules=${effectiveFwCount}`,
        expected: 'Firewall ban rules present whenever Fail2Ban reports active bans',
      },
      ...(desynced
        ? {
            notes:
              'Fail2Ban reports active banned IPs, but zero matching drop/reject rules were found in firewall chains.',
          }
        : {}),
    });
  }

  // HX-FW-006: CrowdSec LAPI / bouncer active
  const crowdsec = parseAdvisorCrowdsecSection(sections['CROWDSEC'] ?? [], secrets);
  if (sections['CROWDSEC'] === undefined) {
    evals.push({
      id: 'HX-FW-006',
      status: 'skip',
      evidence: {
        command: 'cscli bouncers list -o json',
        actual: 'CrowdSec section not probed',
        expected: 'CrowdSec LAPI active with >= 1 valid bouncer',
      },
    });
  } else if (!crowdsec.installed) {
    evals.push({
      id: 'HX-FW-006',
      status: 'fail',
      severityOverride: f2b.available ? 'info' : 'medium',
      exposureOverride: f2b.available ? 1 : 2,
      evidence: {
        command: 'cscli bouncers list -o json',
        actual: 'CROWDSEC_NOT_INSTALLED',
        expected: 'CrowdSec LAPI and firewall bouncer active',
      },
      notes: f2b.available
        ? 'CrowdSec is not installed (Fail2Ban is active; CrowdSec adds collaborative threat blocking).'
        : 'Neither CrowdSec nor Fail2Ban is active on this host.',
    });
  } else {
    const ok = crowdsec.lapiActive !== false && crowdsec.validBouncers > 0;
    evals.push({
      id: 'HX-FW-006',
      status: ok ? 'pass' : 'fail',
      ...(ok ? {} : { severityOverride: 'high' }),
      evidence: {
        command: 'systemctl is-active crowdsec + cscli bouncers list -o json',
        actual: `lapiActive=${String(crowdsec.lapiActive)}, validBouncers=${crowdsec.validBouncers}/${crowdsec.totalBouncers}`,
        expected: 'lapiActive=true and validBouncers >= 1',
      },
    });
  }

  return evals;
}
