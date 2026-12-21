# Playbook: Web Application Attack / Web Shell

| | |
| --- | --- |
| Type | Exploitation of a public web application, web shell use |
| Severity | Critical |
| MITRE ATT&CK | T1190 Exploit Public-Facing Application, T1505.003 Web Shell |
| Detected by | Suricata SID 1000002 (`cmd=` in the URI), web server access logs |
| Automated by | `response_engine.py`: Immediate Actions steps 1-3 |

## What to look for

- command parameters in URLs: `cmd=`, `exec=`, `c=`, `eval(`, `system(`
- SQL injection patterns (`' OR 1=1`, `UNION SELECT`), directory traversal (`../`)
- new or recently changed `.php` / `.jsp` / `.aspx` files under the web root
- the web server user (`www-data`) spawning `sh`, `bash`, `curl`, `wget`, `nc`

## Response Steps

### Immediate Actions (0-10 min)
1. Verify alert authenticity
2. Identify source IP address
3. Block IP
4. Decide whether the server must be isolated (did the request succeed: HTTP 200?)

### Investigation (10-45 min)
1. Read the access log around the alert for every request from the IP
2. Search the web root for web shells and files changed recently
3. Check the processes and network connections owned by www-data
4. Check the database and application logs for changes made by the attacker

### Containment (30-120 min)
1. Move any web shell to quarantine (keep a hashed copy as evidence, do not just delete it)
2. Patch or disable the vulnerable component
3. Rotate application secrets and database credentials
4. Add a WAF or Suricata rule for the exact request that worked

### Recovery (2-8 hours)
1. Rebuild or restore from a known-clean backup if the shell ran commands
2. Bring the site back and watch for the same request pattern
3. Write the incident report with the timeline

## Commands

```bash
IP=203.0.113.50

# Every request from the IP, and which ones the server answered with 200
grep "^$IP " /var/log/apache2/access.log /var/log/nginx/access.log 2>/dev/null
grep -E "(cmd=|exec=|eval\(|system\(|\.\./)" /var/log/apache2/access.log /var/log/nginx/access.log 2>/dev/null

# Possible web shells: PHP files that call command functions, and anything new
grep -rlE "(eval|system|exec|shell_exec|passthru)\s*\(" /var/www --include='*.php'
find /var/www -type f -mmin -1440 -ls

# What is the web server user running right now?
ps -u www-data -o pid,ppid,cmd
sudo ss -tunap | grep -E "www-data|apache|nginx"

# Quarantine with a hash, then block
sha256sum /var/www/html/shell.php | tee -a /opt/soc/reports/evidence.sha256
sudo mv /var/www/html/shell.php /opt/soc/reports/quarantine-shell.php.txt
sudo /opt/soc/scripts/block_ip.sh "$IP" "web_attack"
```
