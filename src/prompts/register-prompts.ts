import type { McpServer } from '@modelcontextprotocol/server';
import { z } from 'zod';

/**
 * Registers curated MCP Prompts for structured, read-first HestiaCP diagnostics.
 */
export function registerPrompts(server: McpServer): void {
  server.registerPrompt(
    'hestia_diagnose_exim',
    {
      title: 'Diagnose Exim4 & Mail Delivery',
      description:
        'Step-by-step diagnostic workflow for Exim mail queues, spoofing blocks, DKIM, and Dovecot auth issues.',
      argsSchema: {
        domain: z.string().optional().describe('Optional affected mail domain.'),
        targetId: z.string().optional().describe('Optional target server ID.'),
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
                '4. If hestiacp-useful-tools is installed (hestia_useful_tools_status), run hestia_mail_forward_audit (mode="audit") and hestia_fail2ban_status.',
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
        user: z.string().optional().describe('Optional HestiaCP username to inspect.'),
        targetId: z.string().optional().describe('Optional target server ID.'),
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
        user: z.string().optional().describe('Optional HestiaCP account owner.'),
        domain: z.string().optional().describe('Optional affected web domain.'),
        targetId: z.string().optional().describe('Optional target server ID.'),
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
        user: z.string().optional().describe('Optional HestiaCP username.'),
        domain: z.string().optional().describe('Optional domain name.'),
        targetId: z.string().optional().describe('Optional target server ID.'),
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
        targetId: z.string().optional().describe('Optional target server ID.'),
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
}
