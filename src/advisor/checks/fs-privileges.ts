import path from 'node:path';
import type { PlatformProfile } from '../../platform/profile.js';
import { redactText } from '../../security/redact.js';
import { parseKeyValueLines } from '../../tools/serverops/parsers.js';
import { parseFileModesSection } from '../../transport/ssh/advisor-probes.js';
import type { AdvisorCheckEvaluation } from '../types.js';

const DANGEROUS_SUID_BASENAMES = new Set([
  'awk',
  'bash',
  'cp',
  'curl',
  'dash',
  'dd',
  'ed',
  'env',
  'find',
  'gawk',
  'gdb',
  'less',
  'mawk',
  'more',
  'mv',
  'nano',
  'nc',
  'ncat',
  'netcat',
  'nmap',
  'node',
  'perl',
  'php',
  'python',
  'python2',
  'python3',
  'ruby',
  'sh',
  'socat',
  'tar',
  'vi',
  'vim',
  'vim.basic',
  'vim.tiny',
  'wget',
  'zsh',
]);

const HIGH_RISK_CAPABILITIES = new Set([
  'cap_setuid',
  'cap_setgid',
  'cap_sys_admin',
  'cap_dac_override',
  'cap_dac_read_search',
  'cap_sys_ptrace',
  'cap_chown',
  'cap_fowner',
  'cap_sys_module',
]);

function hasModeAtMost(modeOctal: number, maxMask: number): boolean {
  // Every bit outside the allowed permission mask must be 0, plus no SUID/SGID/sticky on config files.
  return (modeOctal & ~maxMask) === 0;
}

/**
 * Evaluates filesystem, privilege, SUID, capabilities, UID 0, and sudoers checks (`HX-FS-001`..`HX-FS-009`).
 */
export function evaluateFilesystemChecks(
  sections: Readonly<Record<string, readonly string[]>>,
  profile: PlatformProfile,
  secrets: readonly string[] = [],
): readonly AdvisorCheckEvaluation[] {
  const evals: AdvisorCheckEvaluation[] = [];
  const fileModes = parseFileModesSection(sections['FILE_MODES'] ?? [], secrets);

  // HX-FS-001: /etc/shadow <= 640
  const shadow = fileModes.get('/etc/shadow');
  if (!shadow || shadow.modeOctal === null) {
    evals.push({
      id: 'HX-FS-001',
      status: 'skip',
      evidence: {
        command: 'stat -c "%n|%a|%U:%G" /etc/shadow',
        actual: shadow?.modeStr ?? 'unavailable',
        expected: '<= 0640',
      },
    });
  } else {
    evals.push({
      id: 'HX-FS-001',
      status: hasModeAtMost(shadow.modeOctal, 0o640) ? 'pass' : 'fail',
      evidence: {
        command: 'stat -c "%n|%a|%U:%G" /etc/shadow',
        actual: `mode=${shadow.modeStr} owner=${shadow.owner}`,
        expected: 'mode <= 640',
      },
    });
  }

  // HX-FS-002: /etc/passwd <= 644
  const passwd = fileModes.get('/etc/passwd');
  if (!passwd || passwd.modeOctal === null) {
    evals.push({
      id: 'HX-FS-002',
      status: 'skip',
      evidence: {
        command: 'stat -c "%n|%a|%U:%G" /etc/passwd',
        actual: passwd?.modeStr ?? 'unavailable',
        expected: '<= 0644',
      },
    });
  } else {
    evals.push({
      id: 'HX-FS-002',
      status: hasModeAtMost(passwd.modeOctal, 0o644) ? 'pass' : 'fail',
      evidence: {
        command: 'stat -c "%n|%a|%U:%G" /etc/passwd',
        actual: `mode=${passwd.modeStr} owner=${passwd.owner}`,
        expected: 'mode <= 644',
      },
    });
  }

  // HX-FS-003: /etc/crontab <= 600
  const crontab = fileModes.get('/etc/crontab');
  if (!crontab || crontab.modeOctal === null) {
    evals.push({
      id: 'HX-FS-003',
      status: 'skip',
      evidence: {
        command: 'stat -c "%n|%a|%U:%G" /etc/crontab',
        actual: crontab?.modeStr ?? 'absent',
        expected: '<= 0600',
      },
    });
  } else {
    evals.push({
      id: 'HX-FS-003',
      status: hasModeAtMost(crontab.modeOctal, 0o600) ? 'pass' : 'fail',
      evidence: {
        command: 'stat -c "%n|%a|%U:%G" /etc/crontab',
        actual: `mode=${crontab.modeStr} owner=${crontab.owner}`,
        expected: 'mode <= 600',
      },
    });
  }

  // HX-FS-004: /tmp sticky 1777 + noexec/nosuid mount
  const tmpMode = fileModes.get('/tmp');
  const tmpMountRaw = (sections['TMP_MOUNT'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0)
    .join(',');
  if (!tmpMode || tmpMode.modeOctal === null) {
    evals.push({
      id: 'HX-FS-004',
      status: 'skip',
      evidence: {
        command: 'stat /tmp + /proc/mounts',
        actual: 'unavailable',
        expected: 'mode 1777 with noexec,nosuid',
      },
    });
  } else {
    const hasSticky1777 = (tmpMode.modeOctal & 0o1777) === 0o1777;
    const mountOpts = new Set(
      tmpMountRaw
        .split(',')
        .map((o) => o.trim().toLowerCase())
        .filter((o) => o.length > 0),
    );
    const hasNoexec = mountOpts.has('noexec');
    const hasNosuid = mountOpts.has('nosuid');
    const issues: string[] = [];
    if (!hasSticky1777) issues.push(`mode=${tmpMode.modeStr} (expected 1777)`);
    if (!hasNoexec) issues.push('missing noexec mount option');
    if (!hasNosuid) issues.push('missing nosuid mount option');

    evals.push({
      id: 'HX-FS-004',
      status: issues.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'stat -c "%a" /tmp + awk /proc/mounts',
        actual:
          issues.length === 0
            ? `mode=${tmpMode.modeStr}, options=${tmpMountRaw}`
            : `mode=${tmpMode.modeStr}, options=${tmpMountRaw || 'none'} (${issues.join('; ')})`,
        expected: 'mode=1777 with noexec,nosuid',
      },
    });
  }

  // HX-FS-005: Hestia bin/ world-writable
  const hestiaBinLines = (sections['HESTIA_BIN_WW'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  if (
    !profile.hestiaStack.installed ||
    hestiaBinLines.length === 0 ||
    hestiaBinLines.some((l) => l.includes('HESTIA_BIN_ABSENT'))
  ) {
    evals.push({
      id: 'HX-FS-005',
      status: 'skip',
      evidence: {
        command: 'find /usr/local/hestia/bin -maxdepth 1 -perm -0002',
        actual: 'HestiaCP bin directory absent',
        expected: '0 world-writable files',
      },
    });
  } else {
    const wwFiles = hestiaBinLines.filter((l) => l.startsWith('/'));
    evals.push({
      id: 'HX-FS-005',
      status: wwFiles.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'find /usr/local/hestia/bin -maxdepth 1 -perm -0002',
        actual: wwFiles.length === 0 ? '0 world-writable files' : wwFiles.slice(0, 10).join(', '),
        expected: '0 world-writable files',
      },
    });
  }

  // HX-FS-006: Dangerous SUID binaries
  const suidLines = (sections['SUID_BINS'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.startsWith('/'));
  if (sections['SUID_BINS'] === undefined) {
    evals.push({
      id: 'HX-FS-006',
      status: 'skip',
      evidence: {
        command: 'find /usr/bin /usr/sbin /bin /sbin -perm -4000',
        actual: 'SUID scan unavailable',
        expected: '0 dangerous SUID binaries',
      },
    });
  } else {
    const flagged = suidLines.filter((binPath) =>
      DANGEROUS_SUID_BASENAMES.has(path.posix.basename(binPath).toLowerCase()),
    );
    evals.push({
      id: 'HX-FS-006',
      status: flagged.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'find /usr/bin /usr/sbin /bin /sbin -perm -4000',
        actual:
          flagged.length === 0
            ? `0 dangerous SUID binaries (${suidLines.length} total SUID inspected)`
            : `Flagged SUID binaries: ${flagged.slice(0, 10).join(', ')}`,
        expected: '0 dangerous SUID binaries',
      },
    });
  }

  // HX-FS-007: Excessive file capabilities (getcap)
  const capLines = (sections['CAPS'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  if (capLines.length === 0 || capLines.some((l) => l.includes('GETCAP_ABSENT'))) {
    evals.push({
      id: 'HX-FS-007',
      status: 'skip',
      evidence: {
        command: 'getcap -r /usr/bin /usr/sbin /bin /sbin',
        actual: 'getcap unavailable on host',
        expected: 'No unexpected high-privilege capabilities',
      },
    });
  } else {
    const capEntries = capLines.filter((l) => l.startsWith('/'));
    const excessive = capEntries.filter((entry) => {
      const lower = entry.toLowerCase();
      for (const dangerousCap of HIGH_RISK_CAPABILITIES) {
        if (lower.includes(dangerousCap)) {
          return true;
        }
      }
      return false;
    });
    evals.push({
      id: 'HX-FS-007',
      status: excessive.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'getcap -r /usr/bin /usr/sbin /bin /sbin',
        actual:
          excessive.length === 0
            ? `0 excessive capabilities (${capEntries.length} capability entry/entries reviewed)`
            : excessive.slice(0, 10).join('; '),
        expected: '0 binaries with cap_setuid/cap_sys_admin/cap_dac_override/etc.',
      },
    });
  }

  // HX-FS-008: Extra UID 0 accounts correlated with lastlog
  const uid0Users = (sections['UID0'] ?? [])
    .map((l) => redactText(l.trim(), secrets))
    .filter((l) => l.length > 0);
  if (uid0Users.length === 0) {
    evals.push({
      id: 'HX-FS-008',
      status: 'skip',
      evidence: {
        command: 'awk -F: "$3 == 0 {print $1}" /etc/passwd',
        actual: 'UID 0 check unavailable',
        expected: 'Only root has UID 0',
      },
    });
  } else {
    const extraUid0 = uid0Users.filter((u) => u !== 'root');
    const lastlogMap = new Map<string, string>();
    for (const raw of sections['LASTLOG'] ?? []) {
      const line = redactText(raw.trim(), secrets);
      if (!line || /^Username\b/i.test(line)) continue;
      const firstSpace = line.search(/\s+/);
      if (firstSpace > 0) {
        lastlogMap.set(line.slice(0, firstSpace), line.slice(firstSpace).trim());
      }
    }
    const correlated = extraUid0.map(
      (u) => `${u} (lastlog: ${lastlogMap.get(u) ?? 'unknown'})`,
    );

    evals.push({
      id: 'HX-FS-008',
      status: extraUid0.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'awk /etc/passwd ($3==0) + lastlog',
        actual:
          extraUid0.length === 0
            ? 'UID 0 accounts: root'
            : `Extra UID 0 account(s): ${correlated.join('; ')}`,
        expected: 'Only root holds UID 0',
      },
    });
  }

  // HX-FS-009: NOPASSWD: ALL in /etc/sudoers*
  const sudoersKv = parseKeyValueLines(sections['SUDOERS'] ?? [], secrets);
  const readableCount = Number.parseInt(sudoersKv['readable'] ?? '0', 10);
  const hitsRaw = (sudoersKv['hits'] ?? '').trim();
  if (sections['SUDOERS'] === undefined || !Number.isFinite(readableCount) || readableCount === 0) {
    evals.push({
      id: 'HX-FS-009',
      status: 'skip',
      evidence: {
        command: 'grep -qE "NOPASSWD:\\s*ALL" /etc/sudoers /etc/sudoers.d/*',
        actual: 'sudoers files not readable by current SSH user',
        expected: '0 NOPASSWD: ALL rules',
      },
    });
  } else {
    const hitFiles = hitsRaw
      .split(/\s+/)
      .map((s) => s.trim())
      .filter((s) => s.startsWith('/'));
    evals.push({
      id: 'HX-FS-009',
      status: hitFiles.length === 0 ? 'pass' : 'fail',
      evidence: {
        command: 'grep -qE "NOPASSWD:\\s*ALL" /etc/sudoers /etc/sudoers.d/*',
        actual:
          hitFiles.length === 0
            ? `0 NOPASSWD: ALL matches across ${readableCount} readable sudoers file(s)`
            : `NOPASSWD: ALL found in: ${hitFiles.join(', ')}`,
        expected: '0 blanket NOPASSWD: ALL rules',
      },
    });
  }

  return evals;
}
