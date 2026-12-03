export interface HestiaExitCodeInfo {
  readonly code: number;
  readonly name: string;
  readonly description: string;
  readonly retryable: boolean;
}

export const HESTIA_EXIT_CODES: Readonly<Record<number, HestiaExitCodeInfo>> = {
  0: {
    code: 0,
    name: 'OK',
    description: 'Command completed successfully.',
    retryable: false,
  },
  1: {
    code: 1,
    name: 'E_ARGS',
    description: 'Insufficient or invalid command arguments.',
    retryable: false,
  },
  2: {
    code: 2,
    name: 'E_INVALID',
    description: 'Invalid object or argument format.',
    retryable: false,
  },
  3: {
    code: 3,
    name: 'E_NOTEXIST',
    description: 'Requested object does not exist.',
    retryable: false,
  },
  4: {
    code: 4,
    name: 'E_EXISTS',
    description: 'Target object already exists.',
    retryable: false,
  },
  5: {
    code: 5,
    name: 'E_SUSPENDED',
    description: 'Target object is suspended.',
    retryable: false,
  },
  6: {
    code: 6,
    name: 'E_UNSUSPENDED',
    description: 'Target object is already unsuspended.',
    retryable: false,
  },
  7: {
    code: 7,
    name: 'E_INUSE',
    description: 'Target object is currently in use.',
    retryable: false,
  },
  8: {
    code: 8,
    name: 'E_LIMIT',
    description: 'Package or system limit reached.',
    retryable: false,
  },
  9: {
    code: 9,
    name: 'E_PASSWORD',
    description: 'Invalid password, key, or authentication failure.',
    retryable: false,
  },
  10: {
    code: 10,
    name: 'E_FORBIDEN',
    description: 'Operation forbidden or insufficient permissions.',
    retryable: false,
  },
  11: {
    code: 11,
    name: 'E_DISABLED',
    description: 'Subsystem or feature is disabled.',
    retryable: false,
  },
  12: {
    code: 12,
    name: 'E_PARSING',
    description: 'Configuration or template parsing failed.',
    retryable: false,
  },
  13: {
    code: 13,
    name: 'E_DISK',
    description: 'Insufficient disk space.',
    retryable: true,
  },
  14: {
    code: 14,
    name: 'E_LA',
    description: 'Server load average threshold exceeded.',
    retryable: true,
  },
  15: {
    code: 15,
    name: 'E_CONNECT',
    description: 'Remote host connection failed.',
    retryable: true,
  },
  16: {
    code: 16,
    name: 'E_FTP',
    description: 'FTP backup or transfer error.',
    retryable: true,
  },
  17: {
    code: 17,
    name: 'E_DB',
    description: 'Database server operation failed.',
    retryable: true,
  },
  18: {
    code: 18,
    name: 'E_RRD',
    description: 'RRD statistics update failed.',
    retryable: true,
  },
  19: {
    code: 19,
    name: 'E_UPDATE',
    description: 'System or package update failed.',
    retryable: true,
  },
  20: {
    code: 20,
    name: 'E_RESTART',
    description: 'Service restart failed.',
    retryable: true,
  },
  21: {
    code: 21,
    name: 'E_BACKUP',
    description: 'Backup or restore operation failed.',
    retryable: true,
  },
};

export function getHestiaExitCode(code: number): HestiaExitCodeInfo {
  const known = HESTIA_EXIT_CODES[code];
  if (known) {
    return known;
  }
  return {
    code,
    name: `E_UNKNOWN_${code}`,
    description: `Unmapped HestiaCP exit code (${code}).`,
    retryable: false,
  };
}
