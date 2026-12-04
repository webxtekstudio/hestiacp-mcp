import type { ArgType, CommandDomain, RiskClass } from './types.js';

export type CatalogArgValidatorName =
  | 'dumpFile'
  | 'dumpCompression'
  | 'redirectTarget'
  | 'proxyExtensions'
  | 'mailAccount'
  | 'mailAlias'
  | 'templateOrPackage'
  | 'backupArchive'
  | 'restoreUdir';

export interface CommandOverride {
  readonly summary?: string;
  readonly rawOptions?: string;
  readonly domain?: CommandDomain;
  readonly risk?: RiskClass;
  readonly longRunning?: boolean;
  readonly supportsJson?: boolean;
  readonly argTypeOverrides?: Readonly<Record<string, ArgType>>;
  readonly argPositionTypeOverrides?: Readonly<Record<number, ArgType>>;
  readonly argValidatorOverrides?: Readonly<Record<string, CatalogArgValidatorName>>;
  readonly blockedReason?: string;
  readonly notes?: string;
}

export const BLOCKED_COMMANDS: Readonly<Record<string, string>> = {
  'v-make-tmp-file': 'Internal API temporary file helper; not exposed as an MCP operation.',
  'v-get-user-salt': 'Internal password salt lookup helper; blocked to prevent credential probing.',
  'v-check-user-hash': 'Internal password hash verification helper; blocked for authentication isolation.',
  'v-check-api-key': 'Internal API key verification helper; blocked for authentication isolation.',
  'v-check-access-key': 'Internal access key verification helper; blocked for authentication isolation.',
  'v-check-user-password': 'Internal user password verification helper; blocked for authentication isolation.',
  'v-check-mail-account-hash': 'Internal mail account password hash verifier; blocked for authentication isolation.',
  'v-check-user-2fa': 'Internal two-factor token verification helper; blocked for authentication isolation.',
  'v-generate-password-hash': 'Internal password hash generator accepting raw secrets via CLI arguments.',
  'v-add-sys-dependencies': 'Internal panel Composer dependency bootstrapper.',
  'v-update-sys-hestia-git': 'Installs unverified panel code directly from arbitrary Git branches.',
  'v-run-cli-cmd': 'Executes arbitrary CLI binaries with unquoted arguments; bypasses catalog policy.',
  'v-list-access-key': 'Exposes plaintext SECRET_ACCESS_KEY values in JSON, shell, and plain output.',
  'v-open-fs-config': 'Reads arbitrary service configuration files under /etc and /var/lib, including credential files.',
  'v-open-fs-file': 'Reads arbitrary user home or /tmp files on the host filesystem, including private keys and .env files.',
};

export const COMMAND_OVERRIDES: Readonly<Record<string, CommandOverride>> = {
  'v-add-sys-dependencies': {
    summary: 'Install HestiaCP PHP Composer dependencies',
    rawOptions: '[MODE]',
    domain: 'system',
    risk: 'blocked',
    longRunning: true,
    blockedReason: BLOCKED_COMMANDS['v-add-sys-dependencies'],
  },
  'v-generate-password-hash': {
    summary: 'Generate password hash using HestiaCP crypt helper',
    rawOptions: 'HASH_METHOD SALT PASSWORD',
    domain: 'system',
    risk: 'blocked',
    argTypeOverrides: {
      HASH_METHOD: 'identifier',
      SALT: 'secret',
      PASSWORD: 'secret',
    },
    blockedReason: BLOCKED_COMMANDS['v-generate-password-hash'],
  },
  'v-import-directadmin': {
    summary: 'Import DirectAdmin backup archive to a new user',
    rawOptions: 'BACKUP',
    domain: 'backups',
    risk: 'system',
    longRunning: true,
    argTypeOverrides: {
      BACKUP: 'path',
    },
  },
  'v-quick-install-app': {
    summary: 'Install Quick Install web application via CLI',
    rawOptions: 'action [user] [domain] [app] [options ...]',
    domain: 'web',
    risk: 'system',
    longRunning: true,
    argTypeOverrides: {
      action: 'identifier',
      user: 'user',
      domain: 'domain',
      app: 'identifier',
      options: 'textSafe',
    },
  },
  'v-list-user-backup-restic': {
    summary: 'List a specific user Restic backup snapshot',
    rawOptions: 'USER SNAPSHOT [FORMAT]',
    domain: 'restic',
    risk: 'read',
    supportsJson: true,
    longRunning: true,
  },
  'v-list-user-backups-restic': {
    summary: 'List user Restic backup snapshots',
    rawOptions: 'USER [FORMAT]',
    domain: 'restic',
    risk: 'read',
    supportsJson: true,
    longRunning: true,
  },
  'v-list-user-files-restic': {
    summary: 'List files inside a user Restic backup snapshot',
    rawOptions: 'USER [SNAPSHOT] [FOLDER]',
    domain: 'restic',
    risk: 'read',
    supportsJson: true,
    longRunning: true,
  },
  'v-export-rrd': {
    supportsJson: true,
  },
  'v-import-cpanel': {
    domain: 'backups',
    risk: 'system',
    longRunning: true,
    argTypeOverrides: {
      BACKUP: 'path',
    },
  },
  'v-download-backup': {
    domain: 'backups',
    risk: 'write',
    longRunning: true,
  },
  'v-add-user-package': {
    argTypeOverrides: {
      tmpfile: 'path',
    },
  },
  'v-change-web-domain-ip': {
    argPositionTypeOverrides: {
      3: 'ip',
    },
  },
  'v-get-dns-domain-value': {
    argTypeOverrides: {
      KEY: 'identifier',
    },
  },
  'v-get-mail-account-value': {
    argTypeOverrides: {
      KEY: 'identifier',
    },
  },
  'v-get-mail-domain-value': {
    argTypeOverrides: {
      KEY: 'identifier',
    },
  },
  'v-get-user-value': {
    argTypeOverrides: {
      KEY: 'identifier',
    },
  },
  'v-change-sys-config-value': {
    argTypeOverrides: {
      KEY: 'identifier',
    },
  },
  'v-change-user-config-value': {
    risk: 'system',
    argTypeOverrides: {
      KEY: 'identifier',
    },
  },
  'v-add-user-ssh-key': {
    argTypeOverrides: {
      KEY: 'textSafe',
    },
  },
  'v-delete-user-ssh-key': {
    argTypeOverrides: {
      KEY: 'textSafe',
    },
  },
  'v-restore-user-full-restic': {
    risk: 'system',
    longRunning: true,
    argTypeOverrides: {
      KEY: 'secret',
    },
  },
  'v-check-api-key': {
    argTypeOverrides: {
      KEY: 'secret',
    },
  },
  'v-change-user-rkey': {
    argTypeOverrides: {
      HASH: 'secret',
    },
  },
  'v-revoke-api-key': {
    risk: 'system',
    argTypeOverrides: {
      HASH: 'secret',
    },
  },
  'v-generate-api-key': {
    risk: 'system',
  },
  'v-add-access-key': {
    risk: 'system',
  },
  'v-delete-access-key': {
    risk: 'system',
  },
  'v-open-fs-config': {
    domain: 'file-ops',
    risk: 'blocked',
    blockedReason: BLOCKED_COMMANDS['v-open-fs-config'],
  },
  'v-open-fs-file': {
    domain: 'file-ops',
    risk: 'blocked',
    blockedReason: BLOCKED_COMMANDS['v-open-fs-file'],
  },
  'v-check-fs-permission': {
    domain: 'file-ops',
    risk: 'read',
  },
  'v-search-command': {
    domain: 'system',
    risk: 'read',
  },
  'v-add-mail-account-alias': {
    argTypeOverrides: {
      ALIAS: 'identifier',
    },
    argValidatorOverrides: {
      ACCOUNT: 'mailAccount',
      ALIAS: 'mailAlias',
    },
  },
  'v-delete-mail-account-alias': {
    argTypeOverrides: {
      ALIAS: 'identifier',
    },
    argValidatorOverrides: {
      ACCOUNT: 'mailAccount',
      ALIAS: 'mailAlias',
    },
  },
  'v-dump-database': {
    argValidatorOverrides: {
      FILE: 'dumpFile',
      COMPRESSION: 'dumpCompression',
    },
  },
  'v-add-web-domain-redirect': {
    argValidatorOverrides: {
      REDIRECT: 'redirectTarget',
    },
  },
  'v-add-web-domain': {
    argValidatorOverrides: {
      PROXY_EXTENSIONS: 'proxyExtensions',
    },
  },
  'v-add-web-domain-proxy': {
    argValidatorOverrides: {
      TEMPLATE: 'templateOrPackage',
      EXTENSIONS: 'proxyExtensions',
    },
  },
  'v-change-web-domain-proxy-tpl': {
    argValidatorOverrides: {
      TEMPLATE: 'templateOrPackage',
      EXTENSIONS: 'proxyExtensions',
    },
  },
  'v-restore-user': {
    argValidatorOverrides: {
      BACKUP: 'backupArchive',
      UDIR: 'restoreUdir',
    },
  },
  'v-schedule-user-restore': {
    argValidatorOverrides: {
      BACKUP: 'backupArchive',
      UDIR: 'restoreUdir',
    },
  },
};

const SECRET_TOKENS = new Set([
  'PASSWORD',
  'DBPASS',
  'FTP_PASSWORD',
  'AUTH_PASSWORD',
  'STATS_PASSWORD',
  'SECRET_ACCESS_KEY',
  'HASH',
  'SALT',
  'TOKEN',
  'KEY',
]);

const DOMAIN_TOKENS = new Set(['DOMAIN', 'NEW_DOMAIN', 'TARGET_DOMAIN', 'ALIAS', 'HOSTNAME', 'NS1', 'NS2', 'NS3', 'NS4', 'NS5', 'NS6', 'NS7', 'NS8']);
const IP_TOKENS = new Set(['IP', 'NAT_IP', 'IPV4_CIDR']);
const DB_TOKENS = new Set(['DATABASE', 'DB']);
const PATH_TOKENS = new Set([
  'PATH',
  'DIRECTORY',
  'SRC_DIRECTORY',
  'DST_DIRECTORY',
  'FILE',
  'SRC_FILE',
  'DST_FILE',
  'DATA_FILE',
  'SSL_DIR',
  'SSL_HOME',
  'FTP_PATH',
  'SOURCE',
  'SRC',
  'ARCHIVE',
  'CONFIG',
  'UDIR',
  'FOLDER',
  'TMPFILE',
]);
const YESNO_TOKENS = new Set([
  'RESTART',
  'RESTARRT',
  'FORCE',
  'QUIET',
  'FLUSH',
  'AUTOUPDATE',
  'REFRESH',
  'ANTISPAM',
  'ANTIVIRUS',
  'DKIM',
  'REJECT_SPAM',
  'NOTIFY',
  'UPDATE_SERIAL',
  'UPDATE_USERS',
  'SKIP',
  'INSTALL',
  'REWRITE',
  'TEST',
  'ACTIVE',
  'WEB',
  'DNS',
  'MAIL',
  'CRON',
  'RETURN_HASH',
  'SYSTEM',
]);
const IDENTIFIER_TOKENS = new Set([
  'ACCOUNT',
  'ACTION',
  'API',
  'AUTH_USER',
  'BACKUP',
  'BRANCH',
  'CATEGORY',
  'CHAIN',
  'CHART',
  'CITY',
  'CMD',
  'COUNTRY',
  'DAY',
  'DBUSER',
  'DIRECTION',
  'EXP',
  'FINGERPRINT',
  'FTP_USER',
  'HASH_METHOD',
  'HOUR',
  'HTTPCODE',
  'ID',
  'INTERFACE',
  'IPVERSION',
  'IP_STATUS',
  'JOB',
  'KEY_ALGO',
  'LANGUAGE',
  'LEVEL',
  'MIN',
  'MODE',
  'MONTH',
  'NAME',
  'NETMASK',
  'NEWID',
  'NEW_NAME',
  'NEW_PACKAGE',
  'OBJECT',
  'OLD_NAME',
  'ORG',
  'PACKAGE',
  'PERIOD',
  'RECORD',
  'ROLE',
  'RULE',
  'SERVICE',
  'SHELL',
  'SMTP_SECURITY',
  'SOA',
  'SORT_ORDER',
  'STATE',
  'STATS_USER',
  'STATUS',
  'TEMPLATE',
  'THEME',
  'TIMEZONE',
  'TTL',
  'TYPE',
  'UNIT',
  'USERNAME',
  'VERSION',
  'WDAY',
  'WEBMAIL',
  'ACCESS_KEY_ID',
]);

export function inferArgType(tokenName: string): ArgType {
  const upper = tokenName.toUpperCase();
  if (SECRET_TOKENS.has(upper)) return 'secret';
  if (upper === 'USER' || upper === 'DNS_USER') return 'user';
  if (DOMAIN_TOKENS.has(upper)) return 'domain';
  if (IP_TOKENS.has(upper)) return 'ip';
  if (upper === 'EMAIL') return 'email';
  if (DB_TOKENS.has(upper)) return 'dbName';
  if (PATH_TOKENS.has(upper)) return 'path';
  if (upper === 'FORMAT') return 'format';
  if (YESNO_TOKENS.has(upper)) return 'yesno';
  if (upper === 'PORT') return 'port';
  if (upper === 'PROTOCOL') return 'protocol';
  if (upper === 'SNAPSHOT') return 'snapshotId';
  if (IDENTIFIER_TOKENS.has(upper)) return 'identifier';
  return 'textSafe';
}

function getCommandOverride(name: string): CommandOverride | undefined {
  return Object.hasOwn(COMMAND_OVERRIDES, name) ? COMMAND_OVERRIDES[name] : undefined;
}

export function getCommandArgValidatorOverride(
  commandName: string,
  argName: string,
): CatalogArgValidatorName | undefined {
  const overrides = getCommandOverride(commandName)?.argValidatorOverrides;
  if (!overrides) return undefined;
  if (Object.hasOwn(overrides, argName)) {
    return overrides[argName];
  }
  const upper = argName.toUpperCase();
  return Object.hasOwn(overrides, upper) ? overrides[upper] : undefined;
}

export function classifyDomain(name: string): CommandDomain {
  const override = getCommandOverride(name)?.domain;
  if (override) return override;

  if (name.includes('-restic')) return 'restic';
  if (
    name.includes('-backup') ||
    name.includes('-restore-') ||
    name === 'v-import-cpanel' ||
    name === 'v-import-directadmin'
  ) {
    return 'backups';
  }
  if (name.includes('-firewall')) return 'firewall';
  if (
    name.startsWith('v-restart-') && name !== 'v-restart-system' ||
    name === 'v-start-service' ||
    name === 'v-stop-service' ||
    name === 'v-list-sys-services' ||
    name === 'v-change-sys-service-config'
  ) {
    return 'services';
  }
  if (
    name.includes('letsencrypt') ||
    name.includes('-ssl') ||
    name === 'v-generate-ssl-cert' ||
    name === 'v-update-host-certificate'
  ) {
    return 'ssl';
  }
  if (name.includes('-fs-')) return 'file-ops';
  if (name.includes('-cron-')) return 'cron';
  if (name.includes('-sys-')) return 'system';
  if (name.includes('-database') || name === 'v-dump-database' || name === 'v-import-database') {
    return 'databases';
  }
  if (name.includes('-dns-') || name.includes('-dnssec-') || name.includes('dns-domains') || name.includes('dns-domain')) {
    return 'dns';
  }
  if (name.includes('-mail-')) return 'mail';
  if (
    name.includes('-web-') ||
    name === 'v-dump-site' ||
    name === 'v-add-fastcgi-cache' ||
    name === 'v-delete-fastcgi-cache' ||
    name === 'v-purge-nginx-cache' ||
    name === 'v-quick-install-app' ||
    name === 'v-list-default-php' ||
    name === 'v-add-domain' ||
    name === 'v-delete-domain' ||
    name === 'v-change-domain-owner' ||
    name === 'v-suspend-domain' ||
    name === 'v-unsuspend-domain' ||
    name === 'v-search-domain-owner'
  ) {
    return 'web';
  }
  if (
    name.includes('-user') ||
    name === 'v-acknowledge-user-notification' ||
    name === 'v-add-access-key' ||
    name === 'v-delete-access-key' ||
    name === 'v-list-access-key' ||
    name === 'v-list-access-keys' ||
    name === 'v-rebuild-all' ||
    name === 'v-search-user-object'
  ) {
    return 'users';
  }
  return 'system';
}

export function classifyRisk(name: string): RiskClass {
  if (Object.hasOwn(BLOCKED_COMMANDS, name)) return 'blocked';
  const override = getCommandOverride(name)?.risk;
  if (override) return override;

  if (
    name.startsWith('v-list-') ||
    name.startsWith('v-get-') ||
    name.startsWith('v-search-') ||
    name === 'v-export-rrd'
  ) {
    return 'read';
  }

  if (
    name.includes('-sys-') ||
    name.includes('-firewall') ||
    name.startsWith('v-restart-') ||
    name === 'v-start-service' ||
    name === 'v-stop-service' ||
    name.startsWith('v-restore-') ||
    name.startsWith('v-schedule-user-restore') ||
    name === 'v-import-cpanel' ||
    name === 'v-import-directadmin' ||
    name === 'v-add-backup-host' ||
    name === 'v-add-backup-host-restic' ||
    name === 'v-delete-backup-host' ||
    name === 'v-delete-backup-host-restic' ||
    name === 'v-backup-users' ||
    name === 'v-backup-users-restic' ||
    name === 'v-update-letsencrypt-ssl' ||
    name === 'v-add-letsencrypt-host' ||
    name === 'v-update-host-certificate' ||
    name === 'v-add-cron-letsencrypt-job' ||
    name === 'v-add-cron-restart-job' ||
    name === 'v-add-cron-hestia-autoupdate' ||
    name === 'v-add-cron-job' ||
    name === 'v-change-cron-job' ||
    name === 'v-delete-cron-restart-job' ||
    name === 'v-delete-cron-hestia-autoupdate' ||
    name === 'v-add-web-php' ||
    name === 'v-delete-web-php' ||
    name === 'v-change-user-role' ||
    name === 'v-change-user-shell' ||
    name === 'v-sync-dns-cluster' ||
    name === 'v-update-web-templates' ||
    name === 'v-update-dns-templates' ||
    name === 'v-update-mail-templates' ||
    name === 'v-update-white-label-logo' ||
    name === 'v-add-database-host' ||
    name === 'v-delete-database-host' ||
    name === 'v-suspend-database-host' ||
    name === 'v-unsuspend-database-host' ||
    name === 'v-change-database-host-password' ||
    name === 'v-add-remote-dns-host' ||
    name === 'v-delete-remote-dns-host' ||
    name === 'v-suspend-remote-dns-host' ||
    name === 'v-unsuspend-remote-dns-host' ||
    name === 'v-rebuild-users' ||
    name === 'v-rebuild-all'
  ) {
    return 'system';
  }

  if (name.startsWith('v-delete-')) {
    return 'destructive';
  }

  return 'write';
}

export function isLongRunningCommand(name: string): boolean {
  const override = getCommandOverride(name)?.longRunning;
  if (override !== undefined) return override;

  return (
    name.includes('-backup') ||
    name.includes('-restore') ||
    name.includes('-restic') ||
    name.includes('letsencrypt') ||
    name.startsWith('v-rebuild-') ||
    name.startsWith('v-import-') ||
    name.startsWith('v-dump-') ||
    name === 'v-update-host-certificate' ||
    name === 'v-change-sys-hestia-ssl' ||
    name === 'v-generate-ssl-cert' ||
    name === 'v-update-sys-hestia' ||
    name === 'v-update-sys-hestia-all' ||
    name === 'v-update-web-templates' ||
    name === 'v-update-dns-templates' ||
    name === 'v-update-mail-templates' ||
    name === 'v-add-web-php' ||
    name === 'v-delete-web-php' ||
    name === 'v-add-fs-archive' ||
    name === 'v-extract-fs-archive' ||
    name === 'v-add-sys-roundcube' ||
    name === 'v-add-sys-snappymail' ||
    name === 'v-add-sys-filemanager' ||
    name === 'v-add-sys-web-terminal' ||
    name === 'v-add-sys-cgroups' ||
    name === 'v-add-sys-quota' ||
    name === 'v-add-sys-sftp-jail' ||
    name === 'v-add-sys-ssh-jail' ||
    name === 'v-add-user-sftp-jail' ||
    name === 'v-add-user-composer' ||
    name === 'v-add-user-wp-cli'
  );
}
