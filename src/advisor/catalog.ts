import { VERIFIED_HESTIA_VERSION } from '../catalog/query.js';
import type { AdvisorCatalogEntry, AdvisorCategory } from './types.js';

export const ADVISOR_CATALOG: readonly AdvisorCatalogEntry[] = [
  // === SSH ===
  {
    id: 'HX-SSH-001',
    category: 'SSH',
    title: 'OpenSSH restricts direct root password login (PermitRootLogin)',
    severity: 'critical',
    rationale:
      'Allowing unrestricted root login over SSH exposes the highest-privilege account directly to brute-force and credential-stuffing attacks.',
    toolkitRef: 'v-harden-server pillar 3',
    lockoutRisk: true,
    exposureWeight: 3,
    exploitabilityWeight: 3,
    remediation: {
      toolkit: 'v-harden-server --apply ssh',
      manual: {
        debian:
          'Ensure a non-root sudo user and SSH keys are tested, then set "PermitRootLogin prohibit-password" (or "no") in /etc/ssh/sshd_config.d/99-hardening.conf, run "sshd -t", and "systemctl reload ssh".',
        ubuntu:
          'Ensure a non-root sudo user and SSH keys are tested, then set "PermitRootLogin prohibit-password" (or "no") in /etc/ssh/sshd_config.d/99-hardening.conf, run "sshd -t", and "systemctl reload ssh".',
        fallback:
          'Set "PermitRootLogin prohibit-password" or "no" in /etc/ssh/sshd_config, validate with "sshd -t", and reload sshd.',
      },
    },
  },
  {
    id: 'HX-SSH-002',
    category: 'SSH',
    title: 'OpenSSH disables password authentication when SSH keys are present',
    severity: 'high',
    rationale:
      'Password-based SSH logins remain vulnerable to dictionary and credential-stuffing attacks even when rate-limited.',
    toolkitRef: 'v-harden-server pillar 3',
    lockoutRisk: true,
    exposureWeight: 3,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply ssh',
      manual: {
        debian:
          'Confirm SSH public keys exist in authorized_keys and test key login in a separate terminal first; then set "PasswordAuthentication no" in /etc/ssh/sshd_config.d/99-hardening.conf, run "sshd -t", and "systemctl reload ssh".',
        ubuntu:
          'Confirm SSH public keys exist in authorized_keys and test key login in a separate terminal first; then set "PasswordAuthentication no" in /etc/ssh/sshd_config.d/99-hardening.conf, run "sshd -t", and "systemctl reload ssh".',
        fallback:
          'Verify key-based login first, then set "PasswordAuthentication no" in /etc/ssh/sshd_config, run "sshd -t", and reload sshd.',
      },
    },
  },
  {
    id: 'HX-SSH-003',
    category: 'SSH',
    title: 'OpenSSH limits authentication attempts per connection (MaxAuthTries <= 6)',
    severity: 'medium',
    rationale:
      'High MaxAuthTries allows attackers to test many keys or passwords within a single TCP connection before Fail2Ban registers a disconnect.',
    toolkitRef: 'v-security-audit S10',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply ssh',
      manual: {
        debian:
          'Set "MaxAuthTries 4" in /etc/ssh/sshd_config.d/99-hardening.conf, validate with "sshd -t", and run "systemctl reload ssh".',
        ubuntu:
          'Set "MaxAuthTries 4" in /etc/ssh/sshd_config.d/99-hardening.conf, validate with "sshd -t", and run "systemctl reload ssh".',
        fallback:
          'Set "MaxAuthTries 4" in /etc/ssh/sshd_config, run "sshd -t", and reload sshd.',
      },
    },
  },
  {
    id: 'HX-SSH-004',
    category: 'SSH',
    title: 'OpenSSH disables keyboard-interactive authentication',
    severity: 'medium',
    rationale:
      'Keyboard-interactive (PAM challenge-response) authentication can bypass PasswordAuthentication no and re-expose password prompts.',
    toolkitRef: 'v-harden-server pillar 3',
    lockoutRisk: true,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply ssh',
      manual: {
        debian:
          'Verify key-based SSH login works, then set "KbdInteractiveAuthentication no" in /etc/ssh/sshd_config.d/99-hardening.conf, run "sshd -t", and "systemctl reload ssh".',
        ubuntu:
          'Verify key-based SSH login works, then set "KbdInteractiveAuthentication no" in /etc/ssh/sshd_config.d/99-hardening.conf, run "sshd -t", and "systemctl reload ssh".',
        fallback:
          'Verify key-based SSH login works, then set "KbdInteractiveAuthentication no" in /etc/ssh/sshd_config, run "sshd -t", and reload sshd.',
      },
    },
  },
  {
    id: 'HX-SSH-005',
    category: 'SSH',
    title: 'OpenSSH prohibits empty passwords (PermitEmptyPasswords no)',
    severity: 'critical',
    rationale:
      'Permitting empty passwords allows unauthenticated remote shell access for any account with an empty password hash.',
    toolkitRef: 'v-security-audit S10',
    lockoutRisk: false,
    exposureWeight: 3,
    exploitabilityWeight: 3,
    remediation: {
      toolkit: 'v-harden-server --apply ssh',
      manual: {
        debian:
          'Set "PermitEmptyPasswords no" in /etc/ssh/sshd_config.d/99-hardening.conf, validate with "sshd -t", and run "systemctl reload ssh".',
        ubuntu:
          'Set "PermitEmptyPasswords no" in /etc/ssh/sshd_config.d/99-hardening.conf, validate with "sshd -t", and run "systemctl reload ssh".',
        fallback:
          'Set "PermitEmptyPasswords no" in /etc/ssh/sshd_config, run "sshd -t", and reload sshd.',
      },
    },
  },

  // === KRN ===
  {
    id: 'HX-KRN-001',
    category: 'KRN',
    title: 'Kernel ASLR is enforced at level 2 (kernel.randomize_va_space)',
    severity: 'high',
    rationale:
      'Full Address Space Layout Randomization mitigates memory-corruption exploits against userland daemons.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Write "kernel.randomize_va_space = 2" to /etc/sysctl.d/99-hardening.conf and apply with "sysctl --system".',
        ubuntu:
          'Write "kernel.randomize_va_space = 2" to /etc/sysctl.d/99-hardening.conf and apply with "sysctl --system".',
        fallback:
          'Set "kernel.randomize_va_space = 2" via sysctl -w and persist in /etc/sysctl.d/99-hardening.conf.',
      },
    },
  },
  {
    id: 'HX-KRN-002',
    category: 'KRN',
    title: 'TCP SYN cookies are enabled (net.ipv4.tcp_syncookies = 1)',
    severity: 'medium',
    rationale:
      'SYN cookies protect listening TCP services from SYN flood exhaustion without dropping legitimate connections.',
    toolkitRef: 'v-harden-server pillar 1',
    lockoutRisk: false,
    exposureWeight: 3,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply sysctl',
      manual: {
        debian:
          'Write "net.ipv4.tcp_syncookies = 1" to /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        ubuntu:
          'Write "net.ipv4.tcp_syncookies = 1" to /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        fallback:
          'Set "net.ipv4.tcp_syncookies = 1" in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
      },
    },
  },
  {
    id: 'HX-KRN-003',
    category: 'KRN',
    title: 'Reverse-path filtering is strict (net.ipv4.conf.all.rp_filter = 1)',
    severity: 'medium',
    rationale:
      'Strict reverse-path filtering drops spoofed IPv4 source packets at the kernel ingress boundary.',
    toolkitRef: 'v-harden-server pillar 1',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply sysctl',
      manual: {
        debian:
          'Write "net.ipv4.conf.all.rp_filter = 1" and "net.ipv4.conf.default.rp_filter = 1" to /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        ubuntu:
          'Write "net.ipv4.conf.all.rp_filter = 1" and "net.ipv4.conf.default.rp_filter = 1" to /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        fallback:
          'Set "net.ipv4.conf.all.rp_filter = 1" in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
      },
    },
  },
  {
    id: 'HX-KRN-004',
    category: 'KRN',
    title: 'IPv4/IPv6 ICMP redirects are disabled',
    severity: 'medium',
    rationale:
      'Accepting or sending ICMP redirects enables off-path routing manipulation and Man-in-the-Middle traffic hijacking.',
    toolkitRef: 'v-harden-server pillar 1',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply sysctl',
      manual: {
        debian:
          'Set net.ipv4.conf.all.accept_redirects=0, net.ipv4.conf.all.send_redirects=0, and net.ipv6.conf.all.accept_redirects=0 in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        ubuntu:
          'Set net.ipv4.conf.all.accept_redirects=0, net.ipv4.conf.all.send_redirects=0, and net.ipv6.conf.all.accept_redirects=0 in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        fallback:
          'Disable IPv4/IPv6 accept_redirects and send_redirects in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
      },
    },
  },
  {
    id: 'HX-KRN-005',
    category: 'KRN',
    title: 'IPv4/IPv6 source-routed packets are rejected',
    severity: 'medium',
    rationale:
      'Source routing allows the packet sender to specify routing paths that can bypass network filtering controls.',
    toolkitRef: 'v-harden-server pillar 1',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply sysctl',
      manual: {
        debian:
          'Set net.ipv4.conf.all.accept_source_route=0 and net.ipv6.conf.all.accept_source_route=0 in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        ubuntu:
          'Set net.ipv4.conf.all.accept_source_route=0 and net.ipv6.conf.all.accept_source_route=0 in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        fallback:
          'Set accept_source_route = 0 for IPv4 and IPv6 in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
      },
    },
  },
  {
    id: 'HX-KRN-006',
    category: 'KRN',
    title: 'SUID core dumps are disabled (fs.suid_dumpable = 0)',
    severity: 'medium',
    rationale:
      'Dumping core memory of setuid binaries can leak sensitive credentials and secrets onto disk.',
    toolkitRef: 'v-harden-server pillar 1',
    lockoutRisk: false,
    exposureWeight: 1,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply sysctl',
      manual: {
        debian:
          'Write "fs.suid_dumpable = 0" to /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        ubuntu:
          'Write "fs.suid_dumpable = 0" to /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        fallback:
          'Set "fs.suid_dumpable = 0" in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
      },
    },
  },
  {
    id: 'HX-KRN-007',
    category: 'KRN',
    title: 'Kernel logs martian packets (net.ipv4.conf.all.log_martians = 1)',
    severity: 'low',
    rationale:
      'Logging packets with impossible source addresses aids detection of spoofing or misrouted traffic.',
    lockoutRisk: false,
    exposureWeight: 1,
    exploitabilityWeight: 1,
    remediation: {
      manual: {
        debian:
          'Write "net.ipv4.conf.all.log_martians = 1" to /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        ubuntu:
          'Write "net.ipv4.conf.all.log_martians = 1" to /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        fallback:
          'Set "net.ipv4.conf.all.log_martians = 1" in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
      },
    },
  },
  {
    id: 'HX-KRN-008',
    category: 'KRN',
    title: 'IPv4 packet forwarding is disabled unless container/VPN routing is active',
    severity: 'medium',
    rationale:
      'Unintended IP forwarding on a single-host web server allows the host to route traffic across interfaces unexpectedly.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 1,
    remediation: {
      manual: {
        debian:
          'If Docker/WireGuard routing is not used, set "net.ipv4.ip_forward = 0" in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        ubuntu:
          'If Docker/WireGuard routing is not used, set "net.ipv4.ip_forward = 0" in /etc/sysctl.d/99-hardening.conf and run "sysctl --system".',
        fallback:
          'Set "net.ipv4.ip_forward = 0" unless a router, container bridge, or VPN interface requires forwarding.',
      },
    },
  },

  // === FW ===
  {
    id: 'HX-FW-001',
    category: 'FW',
    title: 'IPv4 and IPv6 firewall policy parity is enforced',
    severity: 'critical',
    rationale:
      'Hosts with global IPv6 connectivity and wildcard :: listeners but no ip6 firewall rules bypass IPv4 firewall controls entirely.',
    toolkitRef: 'v-harden-server pillar 2',
    lockoutRisk: true,
    exposureWeight: 3,
    exploitabilityWeight: 3,
    remediation: {
      toolkit: 'v-harden-server --apply ipv6',
      manual: {
        debian:
          'Configure an ip6 nftables or ip6tables INPUT/FORWARD default-DROP policy allowing loopback, established/related, ICMPv6, and explicitly required public ports.',
        ubuntu:
          'Configure UFW IPv6 or an ip6 nftables/ip6tables INPUT/FORWARD default-DROP policy allowing loopback, established/related, ICMPv6, and required public ports.',
        fallback:
          'Enable an active ip6tables or nftables ip6/inet policy mirroring IPv4 rules before exposing :: services.',
      },
    },
  },
  {
    id: 'HX-FW-002',
    category: 'FW',
    title: 'Sensitive internal database and cache ports are not bound on wildcard interfaces',
    severity: 'critical',
    rationale:
      'Binding MariaDB (3306), PostgreSQL (5432), Redis (6379), Memcached (11211), or Elasticsearch (9200) on 0.0.0.0 or :: risks direct remote exploitation.',
    toolkitRef: 'v-security-audit S20',
    lockoutRisk: false,
    exposureWeight: 3,
    exploitabilityWeight: 3,
    remediation: {
      manual: {
        debian:
          'Bind internal services to 127.0.0.1 (e.g. bind-address = 127.0.0.1 in /etc/mysql/mariadb.conf.d/50-server.cnf) and block external access in firewall rules.',
        ubuntu:
          'Bind internal services to 127.0.0.1 and verify firewall rules drop external ingress on ports 3306, 5432, 6379, 11211, and 9200.',
        fallback:
          'Rebind database/cache daemons to loopback 127.0.0.1 and block public ingress via firewall.',
      },
    },
  },
  {
    id: 'HX-FW-003',
    category: 'FW',
    title: 'HestiaCP admin panel port 8083 is restricted by firewall rules',
    severity: 'medium',
    rationale:
      'Leaving control panel port 8083 open to 0.0.0.0/0 increases exposure to credential attacks and panel vulnerabilities.',
    toolkitRef: 'v-security-audit S20',
    lockoutRisk: true,
    exposureWeight: 3,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Restrict HestiaCP firewall rule for port 8083 to trusted admin/VPN CIDRs using v-update-firewall-rule (or replace the 0.0.0.0/0 rule carefully to avoid locking yourself out).',
        ubuntu:
          'Restrict HestiaCP firewall rule for port 8083 to trusted admin/VPN CIDRs using v-update-firewall-rule.',
        fallback:
          'Limit access to port 8083 in the host firewall to trusted operator IP ranges.',
      },
    },
  },
  {
    id: 'HX-FW-004',
    category: 'FW',
    title: 'Essential Fail2Ban intrusion-prevention jails are active',
    severity: 'high',
    rationale:
      'Without active sshd, recidive, and web jails, repeat brute-force attackers are never automatically banned.',
    toolkitRef: 'v-optimize-fail2ban',
    lockoutRisk: false,
    exposureWeight: 3,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-optimize-fail2ban --apply',
      manual: {
        debian:
          'Enable fail2ban service ("systemctl enable --now fail2ban") and configure sshd, recidive, and web jails in /etc/fail2ban/jail.local.',
        ubuntu:
          'Enable fail2ban service ("systemctl enable --now fail2ban") and configure sshd, recidive, and web jails in /etc/fail2ban/jail.local.',
        fallback:
          'Start Fail2Ban and ensure sshd, recidive, and web jails are enabled in jail.local.',
      },
    },
  },
  {
    id: 'HX-FW-005',
    category: 'FW',
    title: 'Fail2Ban bans are synchronized with active firewall chains',
    severity: 'medium',
    rationale:
      'Desynchronization between Fail2Ban state and iptables/nftables/Hestia firewall rules leaves banned IPs able to reconnect.',
    toolkitRef: 'v-harden-server pillar 4',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --cron-heal',
      manual: {
        debian:
          'Reload fail2ban ("systemctl restart fail2ban") and verify f2b chains/sets match "fail2ban-client status <jail>".',
        ubuntu:
          'Reload fail2ban ("systemctl restart fail2ban") and verify f2b chains/sets match "fail2ban-client status <jail>".',
        fallback:
          'Restart Fail2Ban and inspect firewall ban chains to restore synchronization.',
      },
    },
  },
  {
    id: 'HX-FW-006',
    category: 'FW',
    title: 'CrowdSec LAPI and firewall bouncer are active',
    severity: 'medium',
    rationale:
      'CrowdSec provides collaborative threat intelligence and automated firewall blocking via registered bouncers.',
    toolkitRef: 'v-harden-server pillar 5',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply crowdsec',
      manual: {
        debian:
          'Install and start crowdsec plus crowdsec-firewall-bouncer-nftables (or -iptables), and verify a valid bouncer with "cscli bouncers list".',
        ubuntu:
          'Install and start crowdsec plus crowdsec-firewall-bouncer-nftables (or -iptables), and verify a valid bouncer with "cscli bouncers list".',
        fallback:
          'Ensure CrowdSec LAPI and a valid firewall bouncer are running and registered in cscli bouncers list.',
      },
    },
  },

  // === FS ===
  {
    id: 'HX-FS-001',
    category: 'FS',
    title: '/etc/shadow has restrictive permissions (<= 640)',
    severity: 'critical',
    rationale:
      'World-readable or overly permissive /etc/shadow exposes salted password hashes to local users or compromised web workers.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 3,
    remediation: {
      manual: {
        debian: 'Run "chmod 0640 /etc/shadow && chown root:shadow /etc/shadow".',
        ubuntu: 'Run "chmod 0640 /etc/shadow && chown root:shadow /etc/shadow".',
        fallback: 'Set /etc/shadow permissions to 0640 (or 0600) owned by root:shadow.',
      },
    },
  },
  {
    id: 'HX-FS-002',
    category: 'FS',
    title: '/etc/passwd has safe permissions (<= 644)',
    severity: 'high',
    rationale:
      'Writable /etc/passwd allows any local user or compromised service to add UID 0 accounts.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 3,
    remediation: {
      manual: {
        debian: 'Run "chmod 0644 /etc/passwd && chown root:root /etc/passwd".',
        ubuntu: 'Run "chmod 0644 /etc/passwd && chown root:root /etc/passwd".',
        fallback: 'Set /etc/passwd permissions to 0644 owned by root:root.',
      },
    },
  },
  {
    id: 'HX-FS-003',
    category: 'FS',
    title: '/etc/crontab has restrictive permissions (<= 600)',
    severity: 'medium',
    rationale:
      'Permissive /etc/crontab leaks scheduled administrative tasks and can enable local tampering if group/world writable.',
    lockoutRisk: false,
    exposureWeight: 1,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian: 'Run "chmod 0600 /etc/crontab && chown root:root /etc/crontab".',
        ubuntu: 'Run "chmod 0600 /etc/crontab && chown root:root /etc/crontab".',
        fallback: 'Set /etc/crontab permissions to 0600 owned by root:root.',
      },
    },
  },
  {
    id: 'HX-FS-004',
    category: 'FS',
    title: '/tmp enforces sticky bit (1777) and noexec/nosuid mount options',
    severity: 'medium',
    rationale:
      'Allowing binary execution or setuid binaries from world-writable /tmp simplifies post-exploitation payload staging.',
    toolkitRef: 'v-security-audit S30',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Ensure /tmp has mode 1777 ("chmod 1777 /tmp") and configure a dedicated /tmp mount in /etc/fstab (or systemd tmp.mount) with "noexec,nosuid,nodev".',
        ubuntu:
          'Ensure /tmp has mode 1777 ("chmod 1777 /tmp") and configure /tmp mount options with "noexec,nosuid,nodev" in /etc/fstab or tmp.mount.',
        fallback:
          'Set mode 1777 on /tmp and mount /tmp with noexec,nosuid,nodev.',
      },
    },
  },
  {
    id: 'HX-FS-005',
    category: 'FS',
    title: 'HestiaCP bin/ scripts are not world-writable',
    severity: 'critical',
    rationale:
      'World-writable scripts in /usr/local/hestia/bin allow trivial local privilege escalation to root when invoked by cron, panel, or sudo.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 3,
    remediation: {
      manual: {
        debian:
          'Inspect world-writable files in /usr/local/hestia/bin and restore safe permissions ("chmod o-w /usr/local/hestia/bin/*").',
        ubuntu:
          'Inspect world-writable files in /usr/local/hestia/bin and restore safe permissions ("chmod o-w /usr/local/hestia/bin/*").',
        fallback:
          'Remove world-write permission on all files under /usr/local/hestia/bin.',
      },
    },
  },
  {
    id: 'HX-FS-006',
    category: 'FS',
    title: 'No dangerous SUID binaries exist in system paths',
    severity: 'high',
    rationale:
      'SUID bits on editors, interpreters, or file utilities (GTFOBins) enable immediate local privilege escalation to root.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 3,
    remediation: {
      manual: {
        debian:
          'Audit flagged SUID binaries and strip unexpected SUID bits with "chmod u-s <binary>".',
        ubuntu:
          'Audit flagged SUID binaries and strip unexpected SUID bits with "chmod u-s <binary>".',
        fallback:
          'Remove unexpected SUID bits ("chmod u-s <binary>") on flagged interpreters or utilities.',
      },
    },
  },
  {
    id: 'HX-FS-007',
    category: 'FS',
    title: 'No excessive privileged POSIX file capabilities are assigned',
    severity: 'medium',
    rationale:
      'Capabilities such as cap_setuid, cap_sys_admin, or cap_dac_override on general binaries grant near-root privilege escalation paths.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Inspect capabilities with "getcap -r /usr/bin /usr/sbin" and strip unnecessary capabilities with "setcap -r <binary>".',
        ubuntu:
          'Inspect capabilities with "getcap -r /usr/bin /usr/sbin" and strip unnecessary capabilities with "setcap -r <binary>".',
        fallback:
          'Audit file capabilities via getcap and remove excessive capabilities using setcap -r.',
      },
    },
  },
  {
    id: 'HX-FS-008',
    category: 'FS',
    title: 'Only root holds UID 0 in /etc/passwd',
    severity: 'critical',
    rationale:
      'Additional UID 0 accounts provide silent root-equivalent backdoor access outside standard root auditing.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 3,
    remediation: {
      manual: {
        debian:
          'Audit unexpected UID 0 accounts in /etc/passwd, check their login history, and lock or remove unauthorized accounts ("usermod -L <user>" / "userdel <user>").',
        ubuntu:
          'Audit unexpected UID 0 accounts in /etc/passwd, check their login history, and lock or remove unauthorized accounts ("usermod -L <user>" / "userdel <user>").',
        fallback:
          'Remove or reassign any UID 0 account other than root after forensic review.',
      },
    },
  },
  {
    id: 'HX-FS-009',
    category: 'FS',
    title: 'Sudoers configuration avoids blanket NOPASSWD: ALL rules',
    severity: 'critical',
    rationale:
      'Granting NOPASSWD: ALL allows any compromise of the sudo-enabled service user to execute arbitrary root commands without authentication.',
    lockoutRisk: true,
    exposureWeight: 2,
    exploitabilityWeight: 3,
    remediation: {
      manual: {
        debian:
          'Replace NOPASSWD: ALL in /etc/sudoers or /etc/sudoers.d/* with literal least-privilege rules (use "hestiacp-mcp doctor --print-sudoers") and validate via "visudo -cf".',
        ubuntu:
          'Replace NOPASSWD: ALL in /etc/sudoers or /etc/sudoers.d/* with literal least-privilege rules (use "hestiacp-mcp doctor --print-sudoers") and validate via "visudo -cf".',
        fallback:
          'Replace blanket NOPASSWD: ALL entries with explicit literal commands validated via visudo -cf.',
      },
    },
  },

  // === PATCH ===
  {
    id: 'HX-PATCH-001',
    category: 'PATCH',
    title: 'Automatic security updates are enabled (unattended-upgrades)',
    severity: 'medium',
    rationale:
      'Without unattended-upgrades configured in 20auto-upgrades, critical OS CVEs remain unpatched until manual intervention.',
    toolkitRef: 'v-harden-server pillar 6',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      toolkit: 'v-harden-server --apply apt',
      manual: {
        debian:
          'Install unattended-upgrades and configure /etc/apt/apt.conf.d/20auto-upgrades with APT::Periodic::Update-Package-Lists "1"; and APT::Periodic::Unattended-Upgrade "1";.',
        ubuntu:
          'Install unattended-upgrades and run "dpkg-reconfigure -plow unattended-upgrades" or configure /etc/apt/apt.conf.d/20auto-upgrades.',
        fallback:
          'Enable APT::Periodic::Update-Package-Lists "1" and APT::Periodic::Unattended-Upgrade "1" in /etc/apt/apt.conf.d/20auto-upgrades.',
      },
    },
  },
  {
    id: 'HX-PATCH-002',
    category: 'PATCH',
    title: 'No pending APT security upgrades are outstanding',
    severity: 'high',
    rationale:
      'Pending security package updates leave known vulnerabilities exposed in running network and host services.',
    lockoutRisk: false,
    exposureWeight: 3,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Inspect pending upgrades with "apt-get -s upgrade" and apply security updates cleanly during a maintenance window via "apt-get update && apt-get upgrade".',
        ubuntu:
          'Inspect pending upgrades with "apt-get -s upgrade" and apply security updates cleanly during a maintenance window via "apt-get update && apt-get upgrade".',
        fallback:
          'Review pending security packages and apply OS upgrades in a maintenance window.',
      },
    },
  },
  {
    id: 'HX-PATCH-003',
    category: 'PATCH',
    title: 'Host has no pending kernel or core library reboot required',
    severity: 'medium',
    rationale:
      'Kernel or core shared library (glibc/openssl/systemd) patches do not take full effect until the system or affected services are restarted.',
    lockoutRisk: true,
    exposureWeight: 2,
    exploitabilityWeight: 1,
    remediation: {
      manual: {
        debian:
          'Review /var/run/reboot-required.pkgs and schedule a controlled maintenance reboot ("systemctl reboot") to load updated kernel/libraries.',
        ubuntu:
          'Review /var/run/reboot-required.pkgs and schedule a controlled maintenance reboot ("systemctl reboot") to load updated kernel/libraries.',
        fallback:
          'Inspect /var/run/reboot-required.pkgs and schedule a maintenance reboot when ready.',
      },
    },
  },
  {
    id: 'HX-PATCH-004',
    category: 'PATCH',
    title: 'APT preserves custom configuration files during unattended upgrades',
    severity: 'low',
    rationale:
      'Configuring Dpkg::Options (--force-confdef, --force-confold) prevents non-interactive upgrades from overwriting hardened daemon configs or stalling.',
    toolkitRef: 'v-harden-server pillar 6',
    lockoutRisk: false,
    exposureWeight: 1,
    exploitabilityWeight: 1,
    remediation: {
      toolkit: 'v-harden-server --apply apt',
      manual: {
        debian:
          'Add Dpkg::Options { "--force-confdef"; "--force-confold"; }; in /etc/apt/apt.conf.d/99-keep-custom-configs.',
        ubuntu:
          'Add Dpkg::Options { "--force-confdef"; "--force-confold"; }; in /etc/apt/apt.conf.d/99-keep-custom-configs.',
        fallback:
          'Configure Dpkg::Options --force-confdef and --force-confold in /etc/apt/apt.conf.d/99-keep-custom-configs.',
      },
    },
  },
  {
    id: 'HX-PATCH-005',
    category: 'PATCH',
    title: 'APT package index lists were refreshed within the last 7 days',
    severity: 'low',
    rationale:
      'Stale APT lists mask newly published security advisories and cause apt-get -s upgrade checks to under-report pending patches.',
    lockoutRisk: false,
    exposureWeight: 1,
    exploitabilityWeight: 1,
    remediation: {
      manual: {
        debian:
          'Run hestia_host_maintenance_cleanup with action="refresh_package_lists" (or "apt-get update" on host) to refresh APT package lists.',
        ubuntu:
          'Run hestia_host_maintenance_cleanup with action="refresh_package_lists" (or "apt-get update" on host) to refresh APT package lists.',
        fallback:
          'Refresh APT indexes using hestia_host_maintenance_cleanup (action="refresh_package_lists") or "apt-get update".',
      },
    },
  },
  {
    id: 'HX-PATCH-006',
    category: 'PATCH',
    title: `HestiaCP version matches verified baseline (${VERIFIED_HESTIA_VERSION})`,
    severity: 'medium',
    rationale:
      'Running an outdated or drifted HestiaCP control plane release risks missing upstream security fixes and template hardening.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian: `Verify installed HestiaCP version against ${VERIFIED_HESTIA_VERSION} and plan a HestiaCP upgrade or align target expectedVersion.`,
        ubuntu: `Verify installed HestiaCP version against ${VERIFIED_HESTIA_VERSION} and plan a HestiaCP upgrade or align target expectedVersion.`,
        fallback: `Check /usr/local/hestia/conf/hestia.conf VERSION against ${VERIFIED_HESTIA_VERSION}.`,
      },
    },
  },

  // === WEB ===
  {
    id: 'HX-WEB-001',
    category: 'WEB',
    title: 'Nginx hides version banner (server_tokens off)',
    severity: 'low',
    rationale:
      'Exposing exact Nginx and OS version numbers in Server headers and error pages assists automated vulnerability fingerprinting.',
    toolkitRef: 'v-security-audit S40',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 1,
    remediation: {
      manual: {
        debian:
          'Set "server_tokens off;" inside the http block of /etc/nginx/nginx.conf, test with "nginx -t", and reload nginx.',
        ubuntu:
          'Set "server_tokens off;" inside the http block of /etc/nginx/nginx.conf, test with "nginx -t", and reload nginx.',
        fallback:
          'Add "server_tokens off;" in Nginx http configuration, run "nginx -t", and reload nginx.',
      },
    },
  },
  {
    id: 'HX-WEB-002',
    category: 'WEB',
    title: 'Nginx disables legacy TLS 1.0 and TLS 1.1 protocols',
    severity: 'high',
    rationale:
      'TLS 1.0 and 1.1 are deprecated protocols vulnerable to downgrade and padding-oracle attacks.',
    lockoutRisk: false,
    exposureWeight: 3,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Set "ssl_protocols TLSv1.2 TLSv1.3;" in /etc/nginx/nginx.conf and /etc/nginx/conf.d/*.conf, run "nginx -t", and reload nginx.',
        ubuntu:
          'Set "ssl_protocols TLSv1.2 TLSv1.3;" in /etc/nginx/nginx.conf and /etc/nginx/conf.d/*.conf, run "nginx -t", and reload nginx.',
        fallback:
          'Restrict Nginx ssl_protocols to TLSv1.2 and TLSv1.3, validate with "nginx -t", and reload.',
      },
    },
  },
  {
    id: 'HX-WEB-003',
    category: 'WEB',
    title: 'Nginx configures HTTP request rate limiting (limit_req_zone)',
    severity: 'medium',
    rationale:
      'Rate-limit zones protect WordPress login/XML-RPC endpoints and application backends from volumetric HTTP abuse.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Define a "limit_req_zone" in /etc/nginx/nginx.conf or /etc/nginx/conf.d/ and apply "limit_req" to sensitive endpoints, then run "nginx -t" and reload.',
        ubuntu:
          'Define a "limit_req_zone" in /etc/nginx/nginx.conf or /etc/nginx/conf.d/ and apply "limit_req" to sensitive endpoints, then run "nginx -t" and reload.',
        fallback:
          'Configure limit_req_zone in Nginx http configuration and validate with "nginx -t".',
      },
    },
  },
  {
    id: 'HX-WEB-004',
    category: 'WEB',
    title: 'PHP-FPM pools isolate tenant filesystem access via open_basedir',
    severity: 'high',
    rationale:
      'PHP-FPM pools lacking open_basedir (especially when multiple domains or shared pool users exist) risk cross-tenant filesystem reads.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 3,
    remediation: {
      manual: {
        debian:
          'Configure "php_admin_value[open_basedir]" per tenant pool in /etc/php/*/fpm/pool.d/*.conf (or via HestiaCP backend templates) and reload affected php-fpm services.',
        ubuntu:
          'Configure "php_admin_value[open_basedir]" per tenant pool in /etc/php/*/fpm/pool.d/*.conf and reload affected php-fpm services.',
        fallback:
          'Enforce per-pool open_basedir isolation in PHP-FPM pool configurations and reload php-fpm.',
      },
    },
  },
  {
    id: 'HX-WEB-005',
    category: 'WEB',
    title: 'PHP disables dangerous OS process execution functions (disable_functions)',
    severity: 'medium',
    rationale:
      'Leaving exec, shell_exec, system, passthru, proc_open, and popen enabled simplifies web-shell command execution.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Configure "disable_functions = exec,passthru,shell_exec,system,proc_open,popen" in /etc/php/*/fpm/php.ini and reload php-fpm services.',
        ubuntu:
          'Configure "disable_functions = exec,passthru,shell_exec,system,proc_open,popen" in /etc/php/*/fpm/php.ini and reload php-fpm services.',
        fallback:
          'Restrict dangerous execution functions in PHP-FPM php.ini disable_functions and reload php-fpm.',
      },
    },
  },
  {
    id: 'HX-WEB-006',
    category: 'WEB',
    title: 'WordPress docroots have Nginx xmlrpc.php access controls configured',
    severity: 'medium',
    rationale:
      'Unrestricted xmlrpc.php on WordPress sites is a primary vector for amplification brute-force and pingback abuse.',
    lockoutRisk: false,
    exposureWeight: 3,
    exploitabilityWeight: 2,
    remediation: {
      manual: {
        debian:
          'Apply a HestiaCP WordPress Nginx template or vhost include blocking "= /xmlrpc.php" (return 403/444), test with "nginx -t", and reload nginx.',
        ubuntu:
          'Apply a HestiaCP WordPress Nginx template or vhost include blocking "= /xmlrpc.php" (return 403/444), test with "nginx -t", and reload nginx.',
        fallback:
          'Add an Nginx "location = /xmlrpc.php { deny all; }" rule for each WordPress site and reload nginx.',
      },
    },
  },
  {
    id: 'HX-WEB-007',
    category: 'WEB',
    title: 'Reverse-proxy / Cloudflare real-IP restoration trusts only bounded proxy CIDRs',
    severity: 'medium',
    rationale:
      'Trusting wildcard (/0, split-world /1 pairs, or overly broad) CIDRs in set_real_ip_from / mod_remoteip, using an arbitrary real_ip_header, or omitting real_ip_recursive on with X-Forwarded-For lets clients spoof edge headers, bypassing IP-based bans and corrupting Fail2Ban/CrowdSec forensics.',
    lockoutRisk: false,
    exposureWeight: 2,
    exploitabilityWeight: 1,
    remediation: {
      manual: {
        debian:
          'When behind Cloudflare or a reverse proxy, restrict "set_real_ip_from" in /etc/nginx/conf.d/cloudflare.conf to published proxy CIDRs (never /0 or split-world /1 pairs) paired with "real_ip_header CF-Connecting-IP;" (or "real_ip_header X-Forwarded-For;" plus "real_ip_recursive on;"), run "nginx -t", and reload nginx.',
        ubuntu:
          'When behind Cloudflare or a reverse proxy, restrict "set_real_ip_from" in /etc/nginx/conf.d/cloudflare.conf to published proxy CIDRs (never /0 or split-world /1 pairs) paired with "real_ip_header CF-Connecting-IP;" (or "real_ip_header X-Forwarded-For;" plus "real_ip_recursive on;"), run "nginx -t", and reload nginx.',
        fallback:
          'Configure bounded proxy CIDRs in set_real_ip_from (or Apache RemoteIPTrustedProxy/RemoteIPTrustedProxyList) paired with a valid real_ip_header / RemoteIPHeader (and real_ip_recursive on for X-Forwarded-For), and never trust /0 or full-space split CIDRs.',
      },
    },
  },
];

export const ADVISOR_CATALOG_BY_ID: ReadonlyMap<string, AdvisorCatalogEntry> = new Map(
  ADVISOR_CATALOG.map((entry) => [entry.id, entry]),
);

export function getAdvisorCatalogByCategory(
  category: AdvisorCategory,
): readonly AdvisorCatalogEntry[] {
  return ADVISOR_CATALOG.filter((entry) => entry.category === category);
}
