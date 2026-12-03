<!-- hestiacp-knowledge: scope=core verified_hestia=1.10.10 -->
# HestiaCP Fail2Ban & Firewall Guide

## 1. Verified System Paths (Consult `01-hestia-system-paths.md`)
**CRITICAL:** Fail2Ban state is persisted in SQLite.

| Component | Path |
| :--- | :--- |
| **Active Config** | `/etc/fail2ban/jail.local` |
| **Log File** | `/var/log/fail2ban.log` |
| **Database** | `/var/lib/fail2ban/fail2ban.sqlite3` |
| **Hestia Rules** | `/usr/local/hestia/data/firewall/rules.conf` |

## 2. Check Status
### A. List Active Jails
```bash
sudo -n fail2ban-client status
```
*Common Jails:* `ssh-iptables`, `exim-iptables`, `dovecot-iptables`, `recidive`.

### B. Inspect Specific Jail
```bash
# Syntax: fail2ban-client status JAIL
sudo -n fail2ban-client status ssh-iptables
```

## 3. Unbanning IPs
**Method 1: Hestia CLI (Preferred)**
Removes from Hestia's firewall chain AND Fail2Ban.
```bash
# 1. Find the ban
sudo -n /usr/local/hestia/bin/v-list-firewall-ban json

# 2. Unban
# Syntax: v-delete-firewall-ban IP CHAIN
sudo -n /usr/local/hestia/bin/v-delete-firewall-ban 1.2.3.4 SSH
```

**Method 2: Fail2Ban Client (Direct)**
Use this if Hestia CLI fails or IP is only in Fail2Ban memory.
```bash
# Syntax: fail2ban-client set JAIL unbanip IP
sudo -n fail2ban-client set ssh-iptables unbanip 1.2.3.4
```

## 4. Whitelisting (Permanent)
To prevent a trusted IP/CIDR from being banned while surviving HestiaCP updates (which can overwrite `/etc/fail2ban/jail.local`):

1.  **Create or edit a `.local` drop-in under `jail.d/`:**
    ```bash
    sudo -n nano /etc/fail2ban/jail.d/99-custom-ignoreip.local
    ```
2.  **Add to `[DEFAULT]` `ignoreip` (space separated):**
    ```ini
    [DEFAULT]
    ignoreip = 127.0.0.1/8 ::1 192.0.2.50
    ```
3.  **Validate and reload:**
    ```bash
    sudo -n fail2ban-client -t && sudo -n fail2ban-client reload
    ```
    *Note:* `v-harden-server --whitelist <CIDR>` also persists trusted entries to `/etc/fail2ban/jail.d/99-custom-whitelist.local` and adds them to CrowdSec's `hestia_trusted` allowlist.

## 5. Toolkit Optimization & CrowdSec Synergy
- **Balanced Email Jails (`v-optimize-fail2ban`):** HestiaCP defaults (`maxretry = 3`, `bantime = 604800` / 7 days) often lock out legitimate mail users on credential typos or background IMAP/POP3 retries. `v-optimize-fail2ban` deploys `/etc/fail2ban/jail.d/99-hestiacp-email-hardening.local` (`maxretry = 5`, `findtime = 600`, `bantime = 7200`) with `.local` precedence so settings persist across HestiaCP updates.
- **CrowdSec Collaborative IPS (`v-harden-server --crowdsec`):** CrowdSec runs alongside Fail2Ban using LAPI on `127.0.0.1:8099` and an isolated `nftables` bouncer (`crowdsec` / `crowdsec6` tables). Because it uses isolated `nftables` tables rather than `iptables`, HestiaCP's `v-update-firewall` (`iptables -F`) never wipes CrowdSec bans, while `v-harden-server --cron-heal` repairs Fail2Ban/iptables desyncs and keeps SSH exempted. Use `v-harden-server --unban <IP>` to clear an IP across CrowdSec, HestiaCP firewall, and Fail2Ban together.

## 5. Troubleshooting
**Symptoms:** User can't connect, but site works for others.

1.  **Check Logs for Ban:**
    ```bash
    sudo -n grep "Ban" /var/log/fail2ban.log | grep "1.2.3.4"
    ```
2.  **Check IPTables Direct:**
    Sometimes Hestia/Fail2Ban are out of sync.
    ```bash
    sudo -n iptables -L -n -v | grep "1.2.3.4"
    ```


## Configuration precedence and mail fetchers

Custom jail changes belong in .local files. Jail loading order is jail.conf, jail.d/*.conf, jail.local, then jail.d/*.local (alphabetical within each group); later definitions override earlier values. Note that HestiaCP 1.10.8+ uses `filter = dovecot-hestia` (`/etc/fail2ban/filter.d/dovecot-hestia.conf`) for `dovecot-iptables`, so custom `.local` overrides in `/etc/fail2ban/jail.d/` should adjust `maxretry`, `findtime`, or `bantime` without resetting `filter = dovecot`. Review effective configuration before applying changes. [Debian Fail2Ban manual](https://manpages.debian.org/bookworm/fail2ban/jail.conf.5.en.html), reviewed 2026-10-23.

A mail fetcher timeout can be caused by a banned source address, but also DNS, firewall or service faults. Correlate the exact address and time with Dovecot/Fail2Ban logs. Do not infer a ban from the provider name or whitelist an entire provider range. Correct invalid credentials and evaluate an exact-address unban only within the requested remediation scope.
