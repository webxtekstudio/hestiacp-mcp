import { completable, type McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';
import type { TargetRegistry } from '../config/target-registry.js';
import { ARG_VALIDATORS } from '../security/validators.js';
import { HOST_SYSTEMD_UNITS } from '../tools/host-ops.js';

export const PROMPT_COUNT = 14;

const MAX_COMPLETION_ITEMS = 100;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

const PROMPT_FOCUS_COMPLETIONS = ['all', 'SSH', 'KRN', 'FW', 'FS', 'PATCH', 'WEB'] as const;
const SERVER_PROFILE_OPTIONS = [
  'public_hosting',
  'cloudflare_origin',
  'wordpress_agency',
  'web_only_no_mail',
  'private_panel',
] as const;

const PromptUserSchema = ARG_VALIDATORS.user.optional().describe('Optional HestiaCP username.');
const PromptDomainSchema = ARG_VALIDATORS.domain.optional().describe('Optional domain name.');

const PromptFocusSchema = completable(
  z
    .string()
    .regex(
      /^(?:all|(?:SSH|KRN|FW|FS|PATCH|WEB)(?:,(?:SSH|KRN|FW|FS|PATCH|WEB))*)$/,
      'Invalid focus/categories format (expected "all" or comma-separated SSH, KRN, FW, FS, PATCH, WEB).',
    )
    .max(40)
    .describe('Optional hardening category focus ("all" or comma-separated SSH, KRN, FW, FS, PATCH, WEB).'),
  (value: string) => {
    if (CONTROL_CHAR_REGEX.test(value)) {
      return [];
    }
    const trimmed = value.trim();
    const lastComma = trimmed.lastIndexOf(',');
    if (lastComma !== -1) {
      const prefix = trimmed.slice(0, lastComma + 1);
      const already = new Set(
        trimmed
          .slice(0, lastComma)
          .split(',')
          .map((item) => item.trim().toUpperCase())
          .filter(Boolean),
      );
      const tokenPrefix = trimmed.slice(lastComma + 1).trim().toLowerCase();
      return PROMPT_FOCUS_COMPLETIONS.filter(
        (opt) =>
          opt !== 'all' &&
          !already.has(opt) &&
          opt.toLowerCase().startsWith(tokenPrefix),
      )
        .map((opt) => `${prefix}${opt}`)
        .slice(0, MAX_COMPLETION_ITEMS);
    }
    const prefix = trimmed.toLowerCase();
    return PROMPT_FOCUS_COMPLETIONS.filter((opt) =>
      opt.toLowerCase().startsWith(prefix),
    ).slice(0, MAX_COMPLETION_ITEMS);
  },
).optional();

const PromptServerProfileSchema = completable(
  z
    .enum(SERVER_PROFILE_OPTIONS)
    .describe(
      'Server security profile ("public_hosting", "cloudflare_origin", "wordpress_agency", "web_only_no_mail", or "private_panel").',
    ),
  (value: string) => {
    if (CONTROL_CHAR_REGEX.test(value)) {
      return [];
    }
    const prefix = value.trim().toLowerCase();
    return SERVER_PROFILE_OPTIONS.filter((opt) => opt.toLowerCase().startsWith(prefix)).slice(
      0,
      MAX_COMPLETION_ITEMS,
    );
  },
).optional();

const PromptSystemdUnitSchema = completable(
  z.enum(HOST_SYSTEMD_UNITS).describe('Optional allowlisted systemd unit name.'),
  (value: string) => {
    if (CONTROL_CHAR_REGEX.test(value)) {
      return [];
    }
    const prefix = value.trim().toLowerCase();
    return HOST_SYSTEMD_UNITS.filter((u) => u.toLowerCase().startsWith(prefix)).slice(
      0,
      MAX_COMPLETION_ITEMS,
    );
  },
).optional();

/**
 * Registers curated MCP Prompts for structured, read-first HestiaCP diagnostics.
 */
export function registerPrompts(server: McpServer, registry?: TargetRegistry): void {
  const PromptTargetIdSchema = completable(
    z
      .string()
      .regex(/^[a-z0-9][a-z0-9_-]{0,63}$/, 'Invalid targetId format.')
      .describe('Optional target server ID.'),
    (value: string) => {
      if (CONTROL_CHAR_REGEX.test(value)) {
        return [];
      }
      const prefix = value.trim().toLowerCase();
      const targetIds = registry?.listTargetIds() ?? ['default'];
      return targetIds
        .filter((id) => id.toLowerCase().startsWith(prefix))
        .slice(0, MAX_COMPLETION_ITEMS);
    },
  ).optional();
  server.registerPrompt(
    'hestia_diagnose_exim',
    {
      title: 'Diagnose Exim4 & Mail Delivery',
      description:
        'Step-by-step diagnostic workflow for Exim mail queues, spoofing blocks, DKIM, and Dovecot auth issues.',
      argsSchema: {
        domain: PromptDomainSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ domain, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const domainNote = domain ? ` focusing on domain "${domain}"` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run a read-only Exim4 and mail delivery diagnosis${targetNote}${domainNote}:`,
                '1. Call hestia_get_guide for "09-hestia-exim-troubleshooting" and "15-exim-forensics".',
                '2. Check service status with hestia_list_services (exim4, dovecot, spamd, clamav-daemon).',
                '3. Inspect mail domains/accounts via hestia_list_mail_domains and hestia_list_mail_accounts.',
                '4. If hestiacp-toolkit is installed (hestia_useful_tools_status), run hestia_mail_forward_audit (mode="audit") and hestia_fail2ban_status.',
                '5. Summarize findings, exact root cause, and non-destructive next steps without making unrequested changes.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_diagnose_backups',
    {
      title: 'Diagnose Backups & Restic Snapshots',
      description:
        'Verify classic .tar archives, Restic incremental snapshots, and backup retention status.',
      argsSchema: {
        user: PromptUserSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ user, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const userNote = user ? ` for user "${user}"` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Perform a read-only backup health check${targetNote}${userNote}:`,
                '1. Load hestia_get_guide for "11-hestia-backups".',
                user
                  ? `2. Call hestia_list_backups for user "${user}" and inspect Restic snapshots via hestia_run_read (v-list-user-backups-restic).`
                  : '2. List users with hestia_list_users and inspect per-user backups with hestia_list_backups.',
                '3. Check hestia_useful_tools_status; if installed, run hestia_verify_backups and hestia_restic_status.',
                '4. Distinguish cosmetic tar warnings from real upload or freshness failures before reporting.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_diagnose_web_php',
    {
      title: 'Diagnose Web Stack & PHP-FPM',
      description:
        'Investigate 502/504 timeouts, PHP-FPM saturation, Nginx/Apache templates, and web permissions.',
      argsSchema: {
        user: PromptUserSchema,
        domain: PromptDomainSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ user, domain, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Investigate web stack and PHP-FPM health${targetNote}:`,
                '1. Consult hestia_get_guide for "04-hestia-php-tuning" and "10-hestia-nginx-templates".',
                '2. Check service health via hestia_list_services (nginx, apache2, php*-fpm, mariadb).',
                user && domain
                  ? `3. Inspect domain configuration with hestia_get_web_domain for user="${user}", domain="${domain}".`
                  : '3. Inspect web domains via hestia_list_web_domains.',
                '4. Check firewall bans via hestia_list_firewall_bans and separate brute-force floods from PHP-FPM pool limits.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_diagnose_ssl_dns',
    {
      title: 'Diagnose SSL Certificates & DNS',
      description:
        'Audit Let\'s Encrypt certificates, mail SSL domains, and hosted DNS records.',
      argsSchema: {
        user: PromptUserSchema,
        domain: PromptDomainSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ user, domain, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Audit SSL and DNS configuration${targetNote}:`,
                '1. Consult hestia_get_guide for "07-hestia-ssl-guide".',
                user && domain
                  ? `2. Call hestia_get_web_domain and hestia_list_dns_records for user="${user}", domain="${domain}".`
                  : '2. List domains via hestia_list_web_domains and hestia_list_dns_domains.',
                '3. Verify whether web and mail SSL (mail.<domain>) are both valid and whether DNS/proxy records allow ACME validation.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_post_upgrade_checklist',
    {
      title: 'HestiaCP Post-Upgrade Verification',
      description:
        'Run read-only upgrade readiness, version-hold checks, service syntax checks, and hardening verification.',
      argsSchema: {
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Execute the read-only HestiaCP post-upgrade checklist${targetNote}:`,
                '1. Call hestia_upgrade_check to compare installed version, remote v-* binaries, and toolkit version-hold state.',
                '2. Call hestia_upgrade_verify_post to run nginx -t, apache2ctl -t, fail2ban-client ping, crowdsec -t, sshd -t, and toolkit checks.',
                '3. If hestia_list_services shows any stopped daemon or hestia_upgrade_check reports a hold state, provide the exact terminal remediation commands for the operator.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_routine_maintenance',
    {
      title: 'HestiaCP Routine Maintenance Audit',
      description:
        'Perform a read-only routine server maintenance sweep covering host health, SSL expiry, mail queue, backups, and hardening.',
      argsSchema: {
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run a read-only routine maintenance audit${targetNote}:`,
                '1. Call hestia_health_snapshot to inspect uptime, disk usage, memory pressure, failed systemd units, HestiaCP services, and firewall bans.',
                '2. Call hestia_ssl_expiry_audit to identify any web or mail TLS certificates expiring soon or failing validation.',
                '3. Call hestia_exim_queue_status (when on SSH) and hestia_list_services to confirm mail queue depth and core daemon health.',
                '4. Call hestia_useful_tools_status; when companion scripts are installed, run hestia_verify_backups and hestia_harden_status (audit mode).',
                '5. Present a prioritized maintenance report with non-destructive recommendations and wait for operator approval before running any mutations.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_wordpress_security_checklist',
    {
      title: 'WordPress Post-Create / Clone Security Checklist',
      description:
        'Verify WordPress site hardening, web permissions, SSL, PHP-FPM backend, and absence of exposed backup or config artifacts.',
      argsSchema: {
        user: PromptUserSchema,
        domain: PromptDomainSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ user, domain, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const scopeNote =
        user && domain
          ? ` for user "${user}", domain "${domain}"`
          : domain
            ? ` for domain "${domain}"`
            : user
              ? ` for user "${user}"`
              : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Execute a read-first WordPress post-create or clone security checklist${targetNote}${scopeNote}:`,
                user && domain
                  ? `1. Inspect domain settings, SSL, and PHP-FPM backend via hestia_get_web_domain and hestia_get_web_domain_ssl for user="${user}", domain="${domain}".`
                  : '1. Inspect domain settings, SSL, and PHP-FPM backend via hestia_list_web_domains and hestia_get_web_domain_ssl.',
                '2. Confirm a supported PHP-FPM backend is selected (hestia_list_php_versions) and Nginx/Apache templates properly block xmlrpc.php and sensitive dotfiles.',
                '3. Check hestia_useful_tools_status; if v-fix-web-permissions is installed, run hestia_fix_web_permissions with dryRun=true (audit mode) to verify file/directory ownership and wp-config.php permissions.',
                '4. Verify with the operator that public_html contains zero exposed .bak, .zip, .tar.gz, or .sql dump archives and that wp-config.php uses strict 0640/0600 permissions.',
                '5. Summarize findings and recommended fixes cleanly before requesting approval for any write/system actions.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_incident_triage',
    {
      title: 'Security Incident & Brute-Force Triage',
      description:
        'Run a read-only incident triage across cross-log correlation, web attack spikes, CrowdSec/Fail2Ban bans, host security posture, and PHP-FPM saturation.',
      argsSchema: {
        ip: ARG_VALIDATORS.ip.optional().describe('Optional suspicious IPv4/IPv6.'),
        domain: PromptDomainSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ ip, domain, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const scopeParts: string[] = [];
      if (ip) {
        scopeParts.push(`IP "${ip}"`);
      }
      if (domain) {
        scopeParts.push(`domain "${domain}"`);
      }
      const scopeNote = scopeParts.length > 0 ? ` focusing on ${scopeParts.join(' and ')}` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run a read-only security incident triage${targetNote}${scopeNote}:`,
                ip
                  ? `1. Correlate "${ip}" across web, mail, SSH/auth, and security logs with hestia_cross_log_correlate${domain ? ` (domain="${domain}")` : ''}.`
                  : `1. Check recent suspicious patterns across logs with hestia_cross_log_correlate${domain ? ` (domain="${domain}")` : ''} or hestia_search_logs.`,
                '2. Aggregate high-volume 5xx responses, wp-login.php/xmlrpc.php probes, and top offending source IPs with hestia_web_attack_digest.',
                '3. Inspect active CrowdSec decisions/alerts (hestia_crowdsec_status) and Fail2Ban jail bans (hestia_fail2ban_jails).',
                '4. Audit host hardening posture (hestia_security_posture: sshd, sysctl, IPv6 guard, pending security upgrades) and PHP-FPM worker/ini status (hestia_php_fpm_status).',
                '5. Summarize timeline, impacted services/domains, and containment options cleanly before requesting operator confirmation for any ban or mitigation.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_full_sre_audit',
    {
      title: 'Full Host SRE Health & Security Audit',
      description:
        'Run a comprehensive read-only host audit across system health, deep host diagnostics, security posture, threat hunting, mail deliverability, MariaDB, vhost HTTP probes, SSL expiry, and backups.',
      argsSchema: {
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run a comprehensive read-only SRE host audit${targetNote}:`,
                '1. Collect baseline health and deep host telemetry with hestia_health_snapshot and hestia_deep_host_diagnostics (inodes, mount flags, PSI pressure, NTP sync, reboot state, OOM kills, /var/log size).',
                '2. Audit host hardening and post-compromise indicators using hestia_security_posture and hestia_threat_hunt_snapshot.',
                '3. Check mail queue, ClamAV freshness, and DNSBL/SPF/DMARC/DKIM posture via hestia_mail_deliverability_audit.',
                '4. Inspect database health with hestia_mariadb_health and probe hosted web vhosts locally via hestia_vhost_http_probe.',
                '5. Audit TLS certificates and backup verification status with hestia_ssl_expiry_audit and hestia_backup_verify_status.',
                '6. Summarize findings by severity with non-destructive remediation steps and wait for operator approval before making any changes.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_compromise_triage',
    {
      title: 'Post-Compromise Forensic Triage',
      description:
        'Run a read-only post-compromise investigation across threat hunt indicators, cross-log correlation, web attack spikes, WordPress metadata, CrowdSec, and Fail2Ban.',
      argsSchema: {
        ip: ARG_VALIDATORS.ip.optional().describe('Optional suspicious IPv4/IPv6.'),
        domain: PromptDomainSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ ip, domain, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const scopeParts: string[] = [];
      if (ip) {
        scopeParts.push(`IP "${ip}"`);
      }
      if (domain) {
        scopeParts.push(`domain "${domain}"`);
      }
      const scopeNote = scopeParts.length > 0 ? ` focusing on ${scopeParts.join(' and ')}` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run a read-only post-compromise triage${targetNote}${scopeNote}:`,
                '1. Run hestia_threat_hunt_snapshot to inspect listening internal sockets, fileless/deleted executables, kernel-thread masquerades, /etc/ld.so.preload, /tmp executables, uploads PHP files, and recent persistence changes.',
                ip
                  ? `2. Correlate "${ip}" across web, mail, SSH/auth, Fail2Ban, and Hestia logs with hestia_cross_log_correlate${domain ? ` (domain="${domain}")` : ''}.`
                  : `2. Inspect recent cross-log patterns with hestia_cross_log_correlate${domain ? ` (domain="${domain}")` : ''}.`,
                '3. Aggregate 5xx spikes, login/xmlrpc probes, and top client IPs via hestia_web_attack_digest.',
                '4. Inspect WordPress filesystem metadata and permissions without reading secret files via hestia_wordpress_audit.',
                '5. Review active CrowdSec decisions/alerts (hestia_crowdsec_status) and Fail2Ban jail bans (hestia_fail2ban_jails).',
                '6. Present a concise timeline, confirmed indicators, and containment options before requesting operator approval for any mutation.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_host_triage',
    {
      title: 'Linux Host Control Plane Triage',
      description:
        'Run a read-first Linux host triage starting with hardening advisor and access inventory, then drilling into systemd units, journald logs, CPU/memory/disk hotspots, sockets, APT/cron metadata, and TLS ports before any dryRun-previewed host mutation.',
      argsSchema: {
        unit: PromptSystemdUnitSchema,
        ip: ARG_VALIDATORS.ip.optional().describe('Optional suspicious IPv4/IPv6.'),
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ unit, ip, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const scopeParts: string[] = [];
      if (unit) {
        scopeParts.push(`unit "${unit}"`);
      }
      if (ip) {
        scopeParts.push(`IP "${ip}"`);
      }
      const scopeNote = scopeParts.length > 0 ? ` focusing on ${scopeParts.join(' and ')}` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run a read-first Linux host triage${targetNote}${scopeNote}:`,
                '1. Start with hestia_host_hardening_advisor and hestia_host_access_inventory to surface prioritized host posture findings, active shells/keys, and auth failure correlation.',
                unit
                  ? `2. Inspect systemd state with hestia_host_systemd_inspect (view="summary", view="unit_status", and view="security" for unit="${unit}").`
                  : '2. Inspect systemd unit health and failed services with hestia_host_systemd_inspect (view="summary").',
                unit
                  ? `3. Read bounded journald logs with hestia_host_journal_read (scope="${unit}", since="1h") and check system_errors if needed.`
                  : '3. Read recent bounded journald errors with hestia_host_journal_read (scope="system_errors", since="1h").',
                '4. Check CPU/memory processes, mounts, and /var/log hotspots via hestia_host_resources_inspect (view="all").',
                '5. Inspect interfaces, routes, listening sockets, and resolv.conf via hestia_host_network_inspect (view="all"), plus cron/APT/reboot state via hestia_host_schedule_and_apt_inspect (view="all").',
                '6. Audit local panel/mail TLS certificates (8083, 465, 587, 993) with hestia_host_tls_audit.',
                ip
                  ? `7. If "${ip}" requires IDS review, inspect Fail2Ban/CrowdSec state first before proposing hestia_host_ids_ban_control (or v-delete-firewall-ban in sudo mode) with dryRun=true.`
                  : '7. Summarize findings by severity; if any host remediation is needed (service restart/reload, IDS ban/unban, Exim queue control, or journal/APT cleanup), always run dryRun=true first and wait for explicit operator approval.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_hardening_review',
    {
      title: 'Host Hardening Advisor Review',
      description:
        'Run a prioritized host hardening review with risk-scored findings, toolkit dry-run or distro-specific manual remediation, and before/after OpsSnapshot v2 comparison.',
      argsSchema: {
        focus: PromptFocusSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ focus, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const focusCategories =
        focus && focus !== 'all' ? focus.split(',').filter((c) => c.length > 0) : undefined;
      const focusNote = focusCategories
        ? ` focusing on categories [${focusCategories.join(', ')}]`
        : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run a read-first host hardening review${targetNote}${focusNote}:`,
                '1. Capture a pre-change baseline with hestia_ops_snapshot (schemaVersion=2) so any hardening changes can be verified afterward.',
                focusCategories
                  ? `2. Run hestia_host_hardening_advisor with categories=${JSON.stringify(focusCategories)} and review findings sorted by descending riskScore (respecting any advisor.acceptedChecks).`
                  : '2. Run hestia_host_hardening_advisor across all categories (SSH, KRN, FW, FS, PATCH, WEB) and review findings sorted by descending riskScore (respecting any advisor.acceptedChecks).',
                '3. Prioritize critical and high-risk items (especially correlated IPv6 exposure, SSH lockout checks, and world-reachable docroot or web pool risks), noting any lockoutRisk warnings.',
                '4. Check hestia_useful_tools_status: if v-harden-server is installed, preview remediation safely using hestia_harden_apply with dryRun=true (or hestia_harden_status); otherwise present the distro-specific manual steps from the advisor output.',
                '5. Recommend capturing another hestia_ops_snapshot (v2) after operator-approved changes and running hestia_ops_diff to confirm hardeningFixes with zero regressions.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_guided_hardening_wizard',
    {
      title: 'Guided Host Hardening & Upgrade Wizard',
      description:
        'Guide the operator to choose a server profile, audit port exposure and upgrade impact, build a 3-phase hardening plan, and verify any approved changes via OpsSnapshot and OpsDiff.',
      argsSchema: {
        profile: PromptServerProfileSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ profile, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const profileStep = profile
        ? `1. Use selected server profile "${profile}".`
        : '1. Help the operator pick the server profile that best matches this host: "public_hosting", "cloudflare_origin", "wordpress_agency", "web_only_no_mail", or "private_panel". Confirm the chosen profile before proposing network or firewall changes.';
      const profileArg = profile ? `profile="${profile}"` : 'profile="<chosen_profile>"';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run the read-first Guided Host Hardening & Upgrade Wizard${targetNote}:`,
                profileStep,
                '2. Capture a pre-change baseline with hestia_ops_snapshot (schemaVersion=2).',
                `3. Run hestia_guided_hardening_plan (${profileArg}), hestia_port_exposure_audit (${profileArg}), and hestia_upgrade_impact_plan.`,
                '4. Summarize the 3-phase hardening plan (phase1_safe, phase2_network, phase3_lockout_guarded), listening port exposure findings, and pending package/HestiaCP upgrade preflight warnings, explicitly calling out any lockoutRisk items.',
                '5. If the operator wants to apply safe toolkit or hardening updates (requires HESTIACP_ALLOW_SYSTEM=true / pro or ultra mode), follow the strict workflow: hestia_ops_snapshot -> dryRun=true preview -> explicit human confirmation / confirm=true + confirmationToken -> apply -> post-change hestia_ops_snapshot -> hestia_ops_diff to verify zero regressions.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );

  server.registerPrompt(
    'hestia_diagnose_site_down',
    {
      title: 'Diagnose Site Outage (502 / 504 / Down)',
      description:
        'Run a 1-shot read-only full-stack triage for a downed website across origin HTTP probing, domain error/access logs, PHP error digest, PHP-FPM pools, systemd services, and disk usage.',
      argsSchema: {
        domain: ARG_VALIDATORS.domain
          .refine((d) => !d.startsWith('*.'), {
            message: 'Wildcard domains are not supported for site outage triage.',
          })
          .describe('Domain experiencing outage or 502/504 errors.'),
        user: PromptUserSchema,
        targetId: PromptTargetIdSchema,
      },
    },
    async ({ domain, user, targetId }) => {
      const targetNote = targetId ? ` on target "${targetId}"` : '';
      const userNote = user ? ` (user="${user}")` : '';
      const targetArg = targetId ? `, targetId="${targetId}"` : '';
      const targetOnlyArg = targetId ? ` (targetId="${targetId}")` : '';
      return {
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: [
                `Run a read-only 1-shot full-stack outage triage for domain "${domain}"${userNote}${targetNote}:`,
                'Prerequisite (dynamic/Basic mode): If the diagnostic tools below are not yet loaded, enable toolsets ["diagnostics", "forensics", "serverops", "host"] via hestia_manage_toolsets first.',
                `1. Probe local origin HTTP/TLS status and response latency with hestia_vhost_http_probe (domain="${domain}"${targetArg}).`,
                `2. Tail recent web errors and HTTP 5xx/upstream timeouts via hestia_tail_log using logId="domain-error" and logId="domain-access" (domain="${domain}"${targetArg}).`,
                `3. Digest recent PHP fatal errors, memory limits, and pm.max_children saturation via hestia_php_error_digest (domain="${domain}"${targetArg}) and inspect active pool/ini limits with hestia_php_fpm_status${targetOnlyArg}.`,
                `4. Inspect web, PHP-FPM, and database daemon health via hestia_host_systemd_inspect (view="summary"${targetArg}).`,
                user
                  ? `5. Check for disk, inode, LVM, SMART, or deleted-open-file exhaustion via hestia_disk_usage_breakdown (user="${user}"${targetArg}).`
                  : `5. Check for disk, inode, LVM, SMART, or deleted-open-file exhaustion via hestia_disk_usage_breakdown${targetOnlyArg}.`,
                '6. Correlate the exact root cause (502/504 backend timeout, PHP-FPM pool exhaustion, stopped daemon, or full disk) and present safe remediation steps before requesting operator approval for any changes.',
              ].join('\n'),
            },
          },
        ],
      };
    },
  );
}
