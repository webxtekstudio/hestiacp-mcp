import type { TargetConfig } from '../config/env.js';
import { ApiHestiaTransport } from './api-transport.js';
import { SshHestiaTransport } from './ssh-transport.js';
import type { HestiaTransport } from './types.js';

/**
 * Creates a transport adapter matching the configured target mode.
 */
export function createTransport(target: TargetConfig): HestiaTransport {
  switch (target.transport) {
    case 'api':
      return new ApiHestiaTransport(target);
    case 'ssh':
      return new SshHestiaTransport(target);
  }
}

export { ApiHestiaTransport } from './api-transport.js';
export {
  SshHestiaTransport,
  defaultSshCommandRunner,
  validateSshTargetConfig,
  type SshCommandRunner,
  type SshProcessResult,
  type SshRunnerOptions,
} from './ssh-transport.js';
