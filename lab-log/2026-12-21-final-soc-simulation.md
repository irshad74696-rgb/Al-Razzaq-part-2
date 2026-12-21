# 2026-12-21 · Lab 20: Final SOC simulation

| | |
| --- | --- |
| **Track** | Cyber Security (foundations), final lab |
| **Status** | Built and run end to end in a cloud container with real Suricata 7.0.3, fail2ban 1.0.2, rsyslog, sshd and iptables; 36 tests pass. Not yet run on my laptop or on the Al Nafi VM |
| **Environment** | Lab: provided Ubuntu 20.04 cloud machine. Build and live run: Ubuntu 24.04 container, Python 3.13 |
| **Lab folder** | [`cybersecurity-fundamentals/lab-20-final-soc-simulation/`](../cybersecurity-fundamentals/lab-20-final-soc-simulation/README.md) |

## What the lab covered

A small SOC on one host: rsyslog copying logs to `/opt/soc/logs`, Suricata with custom rules for SSH brute force, web shells and port scans, fail2ban for SSH, a Python log analyzer, IP blocking with iptables, alert notifications, a response engine, three incident response playbooks and a tracker that times each playbook step.

## Commands used

```bash
sudo ./scripts/setup_soc.sh --apply
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo ./scripts/lab_demo.sh --apply --weak-account     # attackers in network namespaces
python3 /opt/soc/scripts/log_analyzer.py
sudo python3 /opt/soc/scripts/response_engine.py --once
sudo iptables -L SOC_BLOCK -n -v --line-numbers
python3 /opt/soc/scripts/playbook_tracker.py complete EXE-34cc35f4 contained
sudo fail2ban-client status sshd
```

Key lines from the live run:

```
[CRITICAL] brute_force   203.0.113.50     6 failed SSH logins from 203.0.113.50 (6 within 5 min)  ESCALATE
[CRITICAL] web_attack    198.51.100.23    SOC web shell command parameter in URI (cmd=)
ESCALATED  ... successful login from the attacking IP: socdemo; privileged account targeted: admin, root
   soc-att1 (203.0.113.50) is cut off (web request timed out)
  contained after 0.1s, within the 15-minute immediate-action window
```

## What broke and how I fixed it

| Problem | Cause | Fix |
| --- | --- | --- |
| Suricata refused the lab's `suricata.yaml` | No `%YAML 1.1` header, and `include:` of a `.rules` file tries to parse rules as YAML | Stock config + one include of an override file; `custom.rules` under `rule-files` |
| Bundled rules failed after my override | Redefining `vars` dropped all the port groups | Do not redefine `vars` |
| `suricata --version`, `fail2ban-client version` failed | Wrong option; the second needs a running server | `suricata -V`, `fail2ban-client -V` |
| rsyslog would write nothing to `/opt/soc` | Runs as `syslog`; AppArmor limits it to `/var/log` on 24.04+ | Group `adm` folder, pre-created files, AppArmor local rule |
| 4 firewall rules for 2 attackers | `iptables -C` never matches a rule with a comment | Look up the source with `iptables -S` in a dedicated chain |
| Suricata's confirmation repeated every playbook step | Each alert started the immediate actions again | Second alert joins the open incident as "Corroborating alert" |
| fail2ban banned after 2 guesses, not 3 | Two matching log lines per guess for a non-existent user | Not a bug, but it means fail2ban acts before the lab's own 5-failure test |

## Takeaway

The automation handles the first minute of an incident; the playbook makes sure the next question is "did they get in?", not "how many times did they try?".
