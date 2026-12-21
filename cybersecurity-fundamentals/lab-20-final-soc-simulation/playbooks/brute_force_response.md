# Playbook: SSH Brute Force

| | |
| --- | --- |
| Type | Brute force against an authentication service (SSH) |
| Severity | High; **Critical** if any login from the attacking IP succeeded |
| MITRE ATT&CK | T1110 Brute Force (T1110.001 Password Guessing, T1110.003 Password Spraying) |
| Detected by | `log_analyzer.py` (5+ failed logins from one IP within 5 minutes in `/opt/soc/logs/auth.log`), Suricata SID 1000001, fail2ban `sshd` jail |
| Automated by | `response_engine.py`: steps 1-3 of Immediate Actions and the success check |

## Escalate straight away if

- a login from the attacking IP **succeeded** (the analyzer marks it `ACCOUNT_COMPROMISE`)
- `root` or another administrative account was targeted
- three or more source IPs are attacking at the same time (spraying from a botnet)

## Response Steps

### Immediate Actions (0-15 min)
1. Verify alert authenticity
2. Identify source IP address
3. Block IP
4. Check for successful logins from same IP

### Investigation (15-60 min)
1. List every account the IP tried and whether those accounts exist
2. Pull the full history for the IP from auth.log, Suricata and web logs
3. Look for lateral movement from any account that logged in
4. Check whether the IP is known-bad (AbuseIPDB, your threat intel feed)

### Containment (30-90 min)
1. Reset passwords for targeted accounts that exist
2. Enforce key-only SSH (PasswordAuthentication no) and MFA where possible
3. Confirm the block holds and no new alerts arrive from the IP
4. Widen the block to the subnet only if several neighbours are attacking

### Recovery (1-4 hours)
1. Write the incident timeline (playbook_tracker.py show <execution id>)
2. Tune the detection threshold if the alert was late or noisy
3. Brief the team and close the incident with an outcome

## Commands

```bash
# What did this IP do?
IP=203.0.113.50
grep "$IP" /opt/soc/logs/auth.log | grep -E "Failed|Invalid|Accepted"

# Did ANY login from it succeed?  (the most important question)
grep "Accepted .* from $IP " /opt/soc/logs/auth.log

# On machines without auth.log (journald only)
journalctl -u ssh --since "1 hour ago" | grep "$IP"

# Block, list, unblock
sudo /opt/soc/scripts/block_ip.sh "$IP" "brute_force"
sudo iptables -L SOC_BLOCK -n -v --line-numbers
sudo /opt/soc/scripts/unblock_ip.sh "$IP" "false positive"

# fail2ban's view
sudo fail2ban-client status sshd
```
