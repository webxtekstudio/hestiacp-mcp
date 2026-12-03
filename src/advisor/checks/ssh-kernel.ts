import type { PlatformProfile } from '../../platform/profile.js';
import {
  parseOptionalInt,
  parseSshdKv,
  parseSysctlKv,
} from '../../tools/serverops/parsers.js';
import {
  parseAuthorizedKeysSummary,
  parseNetworkInterfaces,
} from '../../transport/ssh/advisor-probes.js';
import type { AdvisorCheckEvaluation } from '../types.js';

const SAFE_PERMIT_ROOT_LOGIN = new Set([
  'no',
  'prohibit-password',
  'without-password',
  'forced-commands-only',
]);

/**
 * Evaluates SSH hardening checks (`HX-SSH-001`..`HX-SSH-005`) using effective `sshd -T`
 * output correlated with readable `authorized_keys` key counts for anti-lockout safety.
 */
export function evaluateSshChecks(
  sections: Readonly<Record<string, readonly string[]>>,
  secrets: readonly string[] = [],
): readonly AdvisorCheckEvaluation[] {
  const sshd = parseSshdKv(sections['SSHD'] ?? [], secrets);
  const hasAuthKeysSection = sections['AUTH_KEYS'] !== undefined;
  const authKeys = parseAuthorizedKeysSummary(sections['AUTH_KEYS'] ?? [], secrets);
  const sshdAbsent = Object.keys(sshd).length === 0;

  const evals: AdvisorCheckEvaluation[] = [];

  // HX-SSH-001: PermitRootLogin
  const permitRoot = sshd['permitrootlogin']?.toLowerCase();
  if (sshdAbsent || !permitRoot) {
    evals.push({
      id: 'HX-SSH-001',
      status: 'skip',
      evidence: {
        command: 'sshd -T',
        actual: sshdAbsent ? 'sshd -T returned no effective directives' : 'permitrootlogin unset',
        expected: 'prohibit-password or no',
      },
    });
  } else {
    evals.push({
      id: 'HX-SSH-001',
      status: SAFE_PERMIT_ROOT_LOGIN.has(permitRoot) ? 'pass' : 'fail',
      evidence: {
        command: 'sshd -T (permitrootlogin)',
        actual: `permitrootlogin ${permitRoot}`,
        expected: 'prohibit-password or no',
      },
      ...(permitRoot === 'yes'
        ? {
            lockoutWarning:
              'Verify non-root sudo SSH access before disabling root password login.',
          }
        : {}),
    });
  }

  // HX-SSH-002: PasswordAuthentication correlated with authorized_keys count (anti-lockout)
  const passAuth = sshd['passwordauthentication']?.toLowerCase();
  if (sshdAbsent || !passAuth) {
    evals.push({
      id: 'HX-SSH-002',
      status: 'skip',
      evidence: {
        command: 'sshd -T',
        actual: sshdAbsent
          ? 'sshd -T returned no effective directives'
          : 'passwordauthentication unset',
        expected: 'no (with verified SSH public keys)',
      },
    });
  } else if (passAuth === 'no') {
    evals.push({
      id: 'HX-SSH-002',
      status: 'pass',
      evidence: {
        command: 'sshd -T + authorized_keys count',
        actual: hasAuthKeysSection
          ? `passwordauthentication no (readableFiles=${authKeys.readableFiles}, keyCount=${authKeys.keyCount})`
          : 'passwordauthentication no',
        expected: 'no',
      },
    });
  } else {
    const lockoutWarning = !hasAuthKeysSection
      ? 'ANTI-LOCKOUT WARNING: Could not verify authorized_keys. Ensure an SSH public key is installed and tested before setting PasswordAuthentication no.'
      : authKeys.keyCount > 0
        ? `Verify key-based SSH login in a second session before reloading sshd (detected ${authKeys.keyCount} key(s) across ${authKeys.readableFiles} readable authorized_keys file(s)).`
        : authKeys.readableFiles > 0
          ? 'ANTI-LOCKOUT WARNING: 0 SSH public keys found in readable authorized_keys. Add and verify an SSH public key BEFORE disabling PasswordAuthentication.'
          : 'ANTI-LOCKOUT WARNING: No readable authorized_keys files found under /root or /home/*. Add and test an SSH key BEFORE disabling PasswordAuthentication.';

    evals.push({
      id: 'HX-SSH-002',
      status: 'fail',
      evidence: {
        command: 'sshd -T + authorized_keys count',
        actual: hasAuthKeysSection
          ? `passwordauthentication ${passAuth}, readableFiles=${authKeys.readableFiles}, keyCount=${authKeys.keyCount}`
          : `passwordauthentication ${passAuth}`,
        expected: 'passwordauthentication no (with verified SSH public keys)',
      },
      lockoutWarning,
      ...(authKeys.keyCount === 0
        ? {
            notes:
              'Anti-lockout guard triggered: do not disable PasswordAuthentication until SSH public key authentication is verified.',
          }
        : {}),
    });
  }

  // HX-SSH-003: MaxAuthTries <= 6
  const maxAuthTries = parseOptionalInt(sshd['maxauthtries']);
  if (sshdAbsent || maxAuthTries === null) {
    evals.push({
      id: 'HX-SSH-003',
      status: 'skip',
      evidence: {
        command: 'sshd -T (maxauthtries)',
        actual: 'maxauthtries unavailable',
        expected: '<= 6',
      },
    });
  } else {
    evals.push({
      id: 'HX-SSH-003',
      status: maxAuthTries <= 6 ? 'pass' : 'fail',
      evidence: {
        command: 'sshd -T (maxauthtries)',
        actual: `maxauthtries ${maxAuthTries}`,
        expected: '<= 6',
      },
    });
  }

  // HX-SSH-004: KbdInteractiveAuthentication (or ChallengeResponseAuthentication)
  const kbdAuth =
    sshd['kbdinteractiveauthentication']?.toLowerCase() ??
    sshd['challengeresponseauthentication']?.toLowerCase();
  if (sshdAbsent || !kbdAuth) {
    evals.push({
      id: 'HX-SSH-004',
      status: 'skip',
      evidence: {
        command: 'sshd -T (kbdinteractiveauthentication)',
        actual: 'kbdinteractiveauthentication unavailable',
        expected: 'no',
      },
    });
  } else {
    evals.push({
      id: 'HX-SSH-004',
      status: kbdAuth === 'no' ? 'pass' : 'fail',
      evidence: {
        command: 'sshd -T (kbdinteractiveauthentication)',
        actual: `kbdinteractiveauthentication ${kbdAuth}`,
        expected: 'no',
      },
      ...(kbdAuth !== 'no'
        ? {
            lockoutWarning:
              'Verify key-based SSH login works before disabling KbdInteractiveAuthentication.',
          }
        : {}),
    });
  }

  // HX-SSH-005: PermitEmptyPasswords
  const emptyPw = sshd['permitemptypasswords']?.toLowerCase();
  if (sshdAbsent || !emptyPw) {
    evals.push({
      id: 'HX-SSH-005',
      status: 'skip',
      evidence: {
        command: 'sshd -T (permitemptypasswords)',
        actual: 'permitemptypasswords unavailable',
        expected: 'no',
      },
    });
  } else {
    evals.push({
      id: 'HX-SSH-005',
      status: emptyPw === 'no' ? 'pass' : 'fail',
      evidence: {
        command: 'sshd -T (permitemptypasswords)',
        actual: `permitemptypasswords ${emptyPw}`,
        expected: 'no',
      },
    });
  }

  return evals;
}

/**
 * Evaluates kernel sysctl hardening checks (`HX-KRN-001`..`HX-KRN-008`), correlating
 * `net.ipv4.ip_forward` against active Docker or WireGuard interfaces.
 */
export function evaluateKernelChecks(
  sections: Readonly<Record<string, readonly string[]>>,
  _profile: PlatformProfile,
  secrets: readonly string[] = [],
): readonly AdvisorCheckEvaluation[] {
  const sysctl = parseSysctlKv(sections['SYSCTL'] ?? [], secrets);
  const ifaces = parseNetworkInterfaces(sections['NET_IFACES'] ?? [], secrets);
  const evals: AdvisorCheckEvaluation[] = [];

  const checkExact = (
    id: string,
    key: string,
    expected: string,
  ): AdvisorCheckEvaluation => {
    const actual = sysctl[key];
    if (actual === undefined) {
      return {
        id,
        status: 'skip',
        evidence: {
          command: `sysctl -n ${key}`,
          actual: 'unavailable',
          expected,
        },
      };
    }
    return {
      id,
      status: actual === expected ? 'pass' : 'fail',
      evidence: {
        command: `sysctl -n ${key}`,
        actual: `${key} = ${actual}`,
        expected: `${key} = ${expected}`,
      },
    };
  };

  evals.push(checkExact('HX-KRN-001', 'kernel.randomize_va_space', '2'));
  evals.push(checkExact('HX-KRN-002', 'net.ipv4.tcp_syncookies', '1'));
  evals.push(checkExact('HX-KRN-003', 'net.ipv4.conf.all.rp_filter', '1'));

  // HX-KRN-004: ICMP redirects v4/v6
  const v4AcceptRedir = sysctl['net.ipv4.conf.all.accept_redirects'];
  const v4SendRedir = sysctl['net.ipv4.conf.all.send_redirects'];
  const v6AcceptRedir = sysctl['net.ipv6.conf.all.accept_redirects'];
  const redirPairs = [
    ['net.ipv4.conf.all.accept_redirects', v4AcceptRedir],
    ['net.ipv4.conf.all.send_redirects', v4SendRedir],
    ['net.ipv6.conf.all.accept_redirects', v6AcceptRedir],
  ].filter((pair): pair is [string, string] => pair[1] !== undefined);

  if (redirPairs.length === 0) {
    evals.push({
      id: 'HX-KRN-004',
      status: 'skip',
      evidence: {
        command: 'sysctl accept_redirects/send_redirects',
        actual: 'unavailable',
        expected: '0',
      },
    });
  } else {
    const failing = redirPairs.filter(([, val]) => val !== '0');
    evals.push({
      id: 'HX-KRN-004',
      status: failing.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'sysctl accept_redirects / send_redirects',
        actual: redirPairs.map(([k, v]) => `${k}=${v}`).join(', '),
        expected: 'all = 0',
      },
    });
  }

  // HX-KRN-005: accept_source_route v4/v6
  const v4SrcRoute = sysctl['net.ipv4.conf.all.accept_source_route'];
  const v6SrcRoute = sysctl['net.ipv6.conf.all.accept_source_route'];
  const srcPairs = [
    ['net.ipv4.conf.all.accept_source_route', v4SrcRoute],
    ['net.ipv6.conf.all.accept_source_route', v6SrcRoute],
  ].filter((pair): pair is [string, string] => pair[1] !== undefined);

  if (srcPairs.length === 0) {
    evals.push({
      id: 'HX-KRN-005',
      status: 'skip',
      evidence: {
        command: 'sysctl accept_source_route',
        actual: 'unavailable',
        expected: '0',
      },
    });
  } else {
    const failing = srcPairs.filter(([, val]) => val !== '0');
    evals.push({
      id: 'HX-KRN-005',
      status: failing.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'sysctl accept_source_route (v4/v6)',
        actual: srcPairs.map(([k, v]) => `${k}=${v}`).join(', '),
        expected: 'all = 0',
      },
    });
  }

  evals.push(checkExact('HX-KRN-006', 'fs.suid_dumpable', '0'));
  evals.push(checkExact('HX-KRN-007', 'net.ipv4.conf.all.log_martians', '1'));

  // HX-KRN-008: net.ipv4.ip_forward (exempt/info if Docker docker0/br-* or WireGuard wg* detected)
  const ipForward = sysctl['net.ipv4.ip_forward'];
  if (ipForward === undefined) {
    evals.push({
      id: 'HX-KRN-008',
      status: 'skip',
      evidence: {
        command: 'sysctl -n net.ipv4.ip_forward',
        actual: 'unavailable',
        expected: '0 (or 1 when Docker/WireGuard active)',
      },
    });
  } else if (ipForward === '0') {
    evals.push({
      id: 'HX-KRN-008',
      status: 'pass',
      evidence: {
        command: 'sysctl -n net.ipv4.ip_forward',
        actual: 'net.ipv4.ip_forward = 0',
        expected: '0',
      },
    });
  } else {
    const forwardingIfaces = ifaces.filter(
      (iface) =>
        iface === 'docker0' ||
        iface.startsWith('br-') ||
        iface.startsWith('wg') ||
        iface.startsWith('tailscale'),
    );
    if (forwardingIfaces.length > 0) {
      evals.push({
        id: 'HX-KRN-008',
        status: 'pass',
        severityOverride: 'info',
        evidence: {
          command: 'sysctl -n net.ipv4.ip_forward + ip link',
          actual: `net.ipv4.ip_forward = ${ipForward} (active forwarding interface(s): ${forwardingIfaces.join(', ')})`,
          expected: '0 (exempted for Docker/WireGuard routing)',
        },
        notes: `Exempted: ip_forward=${ipForward} is expected with detected interface(s): ${forwardingIfaces.join(', ')}.`,
      });
    } else {
      evals.push({
        id: 'HX-KRN-008',
        status: 'fail',
        evidence: {
          command: 'sysctl -n net.ipv4.ip_forward + ip link',
          actual: `net.ipv4.ip_forward = ${ipForward} (no Docker/WireGuard interface detected)`,
          expected: '0',
        },
      });
    }
  }

  return evals;
}
