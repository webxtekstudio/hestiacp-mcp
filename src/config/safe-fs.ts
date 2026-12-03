import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
} from 'node:fs';
import path from 'node:path';

export interface SafeReadLocalFileOptions {
  readonly maxBytes: number;
  readonly maxOpenMask?: number;
  readonly skipPosixPermissionCheck?: boolean;
  readonly rootReal?: string;
  readonly label?: string;
}

/**
 * Checks whether a resolved filesystem path stays contained within a resolved root directory.
 */
export function isPathContainedInRoot(rootReal: string, targetReal: string): boolean {
  const normalizedRoot = rootReal.endsWith(path.sep) ? rootReal : `${rootReal}${path.sep}`;
  return targetReal === rootReal || targetReal.startsWith(normalizedRoot);
}

/**
 * Verifies POSIX permission bits do not grant disallowed access on non-Windows hosts.
 */
export function assertPosixPermissions(
  mode: number,
  forbiddenMask: number,
  message: string,
  skipCheck = false,
): void {
  if (!skipCheck && process.platform !== 'win32') {
    if ((mode & forbiddenMask) !== 0) {
      throw new Error(message);
    }
  }
}

/**
 * Reads a regular non-symlink local file safely using O_NOFOLLOW (where supported),
 * fstatSync size/type/permission verification, optional root containment, and bounded readSync.
 */
export function readSafeLocalFile(
  candidatePath: string,
  options: SafeReadLocalFileOptions,
): string {
  const label = options.label ?? path.basename(candidatePath);
  const lstat = lstatSync(candidatePath);
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw new Error(`${label} must be a regular non-symlink file.`);
  }

  if (options.rootReal) {
    const resolvedReal = realpathSync(candidatePath);
    if (!isPathContainedInRoot(options.rootReal, resolvedReal)) {
      throw new Error(`${label} escapes allowed root directory.`);
    }
  }

  const openFlags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  const fd = openSync(candidatePath, openFlags);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`${label} must be a regular non-symlink file.`);
    }
    if (stat.size > options.maxBytes) {
      throw new Error(`${label} exceeds max size (${options.maxBytes} bytes).`);
    }
    if (options.maxOpenMask !== undefined) {
      assertPosixPermissions(
        stat.mode,
        options.maxOpenMask,
        `${label} permissions are too open (${(stat.mode & 0o777).toString(8)}).`,
        options.skipPosixPermissionCheck,
      );
    }

    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(Math.min(Math.max(stat.size, 1), 65_536));
    let totalRead = 0;
    while (true) {
      const bytesRead = readSync(fd, buf, 0, buf.length, null);
      if (bytesRead <= 0) {
        break;
      }
      totalRead += bytesRead;
      if (totalRead > options.maxBytes) {
        throw new Error(`${label} exceeds max size (${options.maxBytes} bytes).`);
      }
      chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    }

    return Buffer.concat(chunks, totalRead).toString('utf8');
  } finally {
    closeSync(fd);
  }
}
