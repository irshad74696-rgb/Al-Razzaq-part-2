# Lab 20: Final SOC Simulation

The last lab of the track puts the earlier ones together into a small Security Operations Centre on one Linux host: central logging, a network IDS, automatic SSH bans, a log analyzer that turns raw logs into graded alerts, a response engine that blocks attackers and opens the right playbook, and a tracker that times every step of the response.

| Layer | Tool | What it does here |
| --- | --- | --- |
| Collect | rsyslog → [`config/50-soc.conf`](config/50-soc.conf) | Copies auth and system logs into `/opt/soc/logs/` |
| Detect (network) | Suricata 7 + [`config/custom.rules`](config/custom.rules) | SSH brute force, web-shell requests, port scans, written to EVE JSON |
| Detect (host) | [`scripts/log_analyzer.py`](scripts/log_analyzer.py) | Brute force from the auth log (5 failures in 5 min), Suricata alerts grouped, cross-sensor correlation, escalation flags |
| First response | fail2ban + [`config/jail.local`](config/jail.local) | Bans an SSH guesser on the SSH port within seconds |
| Respond | [`scripts/response_engine.py`](scripts/response_engine.py) → [`scripts/block_ip.sh`](scripts/block_ip.sh) | Blocks the IP on every port, raises alerts, starts the playbook, archives the report |
| Notify | [`scripts/send_alert.py`](scripts/send_alert.py) | JSON file per alert, one-line log, optional Slack/Teams webhook |
| Procedure | [`playbooks/`](playbooks/) + [`scripts/playbook_tracker.py`](scripts/playbook_tracker.py) | Brute force, web attack and port scan playbooks; every step timestamped, time-to-contain checked against the playbook's deadline |

**It ran for real.** [`scripts/lab_demo.sh`](scripts/lab_demo.sh) builds a small lab network with two attacker machines (network namespaces with their own IP addresses), runs real attacks against real sshd, a web server, Suricata and iptables, and records what happened. Output of that run: [full transcript](samples/lab_demo-output.txt), [analysis report](samples/analysis_report-live-run.json), [auth log](samples/auth-live-run.log), [Suricata alerts](samples/suricata-eve-alerts-live-run.json), [response decisions](samples/response_actions-live-run.log), [alerts](samples/all_alerts-live-run.log), [playbook summary](samples/playbook_summary-live-run.json).

## Contents

1. [Files](#1-files)
2. [Setup](#2-setup)
3. [Quick start](#3-quick-start)
4. [Task 1: SOC infrastructure](#4-task-1-soc-infrastructure)
5. [Task 2: threat detection](#5-task-2-threat-detection)
6. [Task 3: automated response](#6-task-3-automated-response)
7. [Task 4: playbooks and the tracker](#7-task-4-playbooks-and-the-tracker)
8. [Task 5: what the live run showed](#8-task-5-what-the-live-run-showed)
9. [What I changed from the lab text, and why](#9-what-i-changed-from-the-lab-text-and-why)
10. [How I tested it](#10-how-i-tested-it)
11. [Troubleshooting](#11-troubleshooting)
12. [Takeaway](#12-takeaway)

## 1. Files

| File | What it does |
| --- | --- |
| [`scripts/setup_soc.sh`](scripts/setup_soc.sh) | Installs the tools, builds `/opt/soc`, installs the rsyslog, Suricata and fail2ban configs, checks each one before restarting the service. Dry run unless `--apply` |
| [`scripts/log_analyzer.py`](scripts/log_analyzer.py) | The analyzer (the lab's `SOCAnalyzer` class, completed) |
| [`scripts/send_alert.py`](scripts/send_alert.py) | Alert notification and logging |
| [`scripts/block_ip.sh`](scripts/block_ip.sh), [`scripts/unblock_ip.sh`](scripts/unblock_ip.sh) | Validated, allowlist-aware, idempotent IP blocking in a dedicated `SOC_BLOCK` chain, and its undo |
| [`scripts/response_engine.py`](scripts/response_engine.py) | The lab's `ResponseEngine`, completed: rules, dedup across restarts, rate limit, dry run, playbook start, archive |
| [`scripts/playbook_tracker.py`](scripts/playbook_tracker.py) | The lab's `PlaybookTracker`, completed, with a CLI |
| [`scripts/soc_common.py`](scripts/soc_common.py) | Shared paths (`SOC_HOME`), severities, allowlist, atomic JSON writes |
| [`scripts/simulate_attacks.sh`](scripts/simulate_attacks.sh) | SSH password guessing, a SYN scan and a web-shell request against a host you own |
| [`scripts/lab_demo.sh`](scripts/lab_demo.sh) | The whole exercise end to end on an isolated lab network, then cleans up |
| [`config/`](config/) | `50-soc.conf` (rsyslog), `soc-overrides.yaml` + `custom.rules` (Suricata), `jail.local` (fail2ban), `allowlist.txt` |
| [`playbooks/`](playbooks/) | Brute force, web attack and port scan playbooks |
| [`samples/`](samples/) | A hand-written auth log with edge cases, plus every output of the live run |
| [`tests/test_soc.py`](tests/test_soc.py) | 36 tests |
| [`social/`](social/) | Post text and graphic for sharing the lab |

## 2. Setup

```bash
git clone https://github.com/irshad74696-rgb/Al-Razzaq-part-2.git
cd Al-Razzaq-part-2/cybersecurity-fundamentals/lab-20-final-soc-simulation

sudo ./scripts/setup_soc.sh            # read what it would change
sudo ./scripts/setup_soc.sh --apply    # do it (add --interface ens5 if auto-detect picks wrong)
```

No Python packages beyond the standard library are needed. `pytest` only for the tests.

## 3. Quick start

```bash
# Safe, isolated, end-to-end: two attacker namespaces, real sensors, real blocks, then cleanup
sudo ./scripts/lab_demo.sh --apply --weak-account

# Or by hand, against your own logs
python3 /opt/soc/scripts/log_analyzer.py
jq '.alerts[] | {severity, alert_type, source_ip, description}' /opt/soc/reports/analysis_report.json
sudo python3 /opt/soc/scripts/response_engine.py --once --dry-run   # decide, but block nothing
sudo python3 /opt/soc/scripts/response_engine.py --analyze           # continuous, every 30 s
sudo /opt/soc/scripts/unblock_ip.sh --list
```

`--weak-account` creates a throwaway account `socdemo` with a guessable password so the "attacker got in" escalation path can be seen; it is deleted at cleanup. Use it on a lab VM only.

## 4. Task 1: SOC infrastructure

`setup_soc.sh` follows the lab's three steps, but three of them did not work as written on Suricata 7 / Ubuntu 24.04 (details in [section 9](#9-what-i-changed-from-the-lab-text-and-why)):

- **Folders.** `/opt/soc/{logs,scripts,playbooks,alerts,reports,config}`, owned by you, except `logs/`, which is group `adm`, setgid, group-writable, because rsyslog writes there as user `syslog`.
- **rsyslog.** `auth,authpriv.*` → `auth.log`, everything else → `system.log`, full timestamps with year and timezone. On Ubuntu 24.04+ the script also adds an AppArmor rule; without it rsyslog writes nothing to `/opt/soc` and reports no error.
- **Suricata.** The stock `suricata.yaml` is kept and one line is added: `include: /etc/suricata/soc-overrides.yaml`. The override sets the log folder, the EVE outputs (alert, http, dns, ssh, flow), the capture interface (auto-detected, because Al Nafi's and most cloud VMs do not call it `eth0`) and adds `custom.rules` to `rule-files`. `suricata -T` checks it before the restart.

## 5. Task 2: threat detection

**Suricata rules** ([`custom.rules`](config/custom.rules)): SID 1000001 counts *new connections* to port 22 (5 in 60 s), SID 1000002 matches `cmd=` in the HTTP URI, SID 1000003 counts SYNs (10 in 10 s). Each has a `classtype` and `priority`, so the EVE severity means something.

**fail2ban** bans after 3 failures in 10 minutes for an hour, reading the SOC's own `auth.log` and using the SSH port `sshd -T` reports (mine is 2222, not 22).

**`log_analyzer.py`** completes the three TODO methods:

- `analyze_auth_logs` reads classic and RFC 3339 syslog, `sshd` and `sshd-session` (the process name since OpenSSH 9.8, so Ubuntu 25.10), expands `message repeated N times`, and counts each guess once: a wrong password for a non-existent user writes both `Invalid user` and `Failed password for invalid user`, so `Invalid user` only counts for a session that logged no failure (a key-only or `BatchMode` client). An alert needs 5 failures inside any 5-minute window, so a slow guesser spread over hours is not mixed up with a burst. It then asks the questions the playbook asks: **did a login from that IP succeed afterwards** (severity becomes critical and the alert is escalated) and was `root` or `admin` targeted.
- `analyze_suricata_logs` reads EVE JSON line by line, skips half-written lines, and groups alerts by rule and source, so a scan that fires 40 times is one alert with `count: 40`. Custom SIDs map to an alert type, severity, MITRE technique and playbook; any other rule gets its severity from Suricata's priority.
- `generate_report` correlates sensors (an auth-log brute force also seen by Suricata gets `corroborated_by`), counts by severity, type and source, flags three or more brute-forcing IPs as a distributed attack, and writes the report atomically so the response engine never reads half a file.

## 6. Task 3: automated response

**`block_ip.sh`** validates the address (each IPv4 octet 0-255, no leading zeros, IPv6 via Python's `ipaddress`), refuses loopback, the host's own addresses and anything in `allowlist.txt`, then inserts `-s IP -j DROP` with a comment into its own `SOC_BLOCK` chain (jumped to from INPUT and FORWARD). It logs every outcome to `blocked_ips.log` and raises `IP_BLOCKED` or `BLOCK_FAILED` through `send_alert.py`. Exit codes tell the engine what happened: 0 blocked or already blocked, 1 invalid, 2 allowlisted, 3 firewall error.

**`send_alert.py`** writes `alerts/<TYPE>_<timestamp>.json` (microseconds plus exclusive create, so two alerts in one second never overwrite each other), appends a readable line to `all_alerts.log`, and posts to `SOC_WEBHOOK_URL` if set. A webhook failure is logged, never fatal.

**`response_engine.py`** reads the report and for each alert decides: duplicate (handled in an earlier pass; state survives restarts), allowlisted, no rule, below the rule's minimum severity, rate-limited (at most 25 blocks per pass, so a flood of spoofed alerts cannot turn the firewall into a denial of service on yourself), or block. Every decision goes to `response_actions.log`. It starts the matching playbook and logs the automated steps; a second alert for the same incident (Suricata confirming the auth log) joins the open playbook as a "Corroborating alert" instead of starting a duplicate. Escalations raise `ACCOUNT_COMPROMISE` at critical. Then the report is archived. `--once`, `--analyze`, `--dry-run`, `--interval`, and SIGTERM / Ctrl+C stop it cleanly.

## 7. Task 4: playbooks and the tracker

The three playbooks ([brute force](playbooks/brute_force_response.md), [web attack](playbooks/web_attack_response.md), [port scan](playbooks/port_scan_response.md)) follow the lab's structure: classification, indicators, then timed phases, then commands. The lab's response engine auto-blocks port scans but had no playbook for them, so I added one. Commands were checked against this setup (the blocks are in `SOC_BLOCK`, not directly in INPUT; journald-only hosts have no `auth.log`).

`playbook_tracker.py` stores everything as an append-only JSON-lines log, so the log *is* the incident's audit trail and nothing is edited in place. It reads the phase headings, e.g. `### Immediate Actions (0-15 min)`, and reports time to contain against that deadline:

```bash
python3 playbook_tracker.py checklist brute_force
python3 playbook_tracker.py list
python3 playbook_tracker.py step EXE-34cc35f4 "Reset passwords for targeted accounts that exist" completed --note "socdemo removed"
python3 playbook_tracker.py complete EXE-34cc35f4 contained
```

```
EXE-34cc35f4  brute_force  incident INC-brute_force-203.0.113.50  completed / contained
  +     0.0s  completed   Verify alert authenticity  (auth.log: 6 failed SSH logins from 203.0.113.50 (6 within 5 min))
  +     0.0s  completed   Identify source IP address  (203.0.113.50)
  +     0.1s  completed   Block IP  (blocked)
  +     0.1s  completed   Check for successful logins from same IP  (successful login from the attacking IP: socdemo)
  +     0.2s  completed   Corroborating alert  (suricata: SOC SSH brute force - 5+ new connections in 60s (1 event(s) from 203.0.113.50))
  +    21.1s  completed   List every account the IP tried  (invalid_user admin root test oracle ubuntu, then socdemo (success))
  +    21.2s  completed   Reset passwords for targeted accounts that exist  (socdemo locked and removed)
  contained after 0.1s, within the 15-minute immediate-action window
```

## 8. Task 5: what the live run showed

The run ([transcript](samples/lab_demo-output.txt)): attacker 1 (203.0.113.50) guessed SSH passwords 6 times as `invalid_user`, `admin`, `root`, `test`, `oracle`, `ubuntu`, then logged in to `socdemo` with a weak password. Attacker 2 (198.51.100.23) SYN-scanned ports 1-200 and requested `/uploads/shell.php?cmd=id`.

```
[CRITICAL] brute_force   203.0.113.50     6 failed SSH logins from 203.0.113.50 (6 within 5 min)  ESCALATE
[CRITICAL] web_attack    198.51.100.23    SOC web shell command parameter in URI (cmd=) (1 event(s) from 198.51.100.23)
[HIGH    ] brute_force   203.0.113.50     SOC SSH brute force - 5+ new connections in 60s (1 event(s) from 203.0.113.50)
[MEDIUM  ] port_scan     198.51.100.23    SOC port scan - 10+ SYNs in 10s (1 event(s) from 198.51.100.23)
Analysis complete: 4 alerts generated (critical 2, high 1, medium 1)

BLOCK_BLOCKED         type=brute_force severity=critical ip=203.0.113.50
ESCALATED             ... successful login from the attacking IP: socdemo; privileged account targeted: admin, root
BLOCK_BLOCKED         type=web_attack  severity=critical ip=198.51.100.23
BLOCK_ALREADY_BLOCKED type=brute_force severity=high     ip=203.0.113.50
BLOCK_ALREADY_BLOCKED type=port_scan   severity=medium   ip=198.51.100.23

   soc-att1 (203.0.113.50) is cut off (web request timed out)
   soc-att2 (198.51.100.23) is cut off (web request timed out)
1        3   180 DROP  ...  198.51.100.23   /* soc: web_attack 2026-12-21 18:47:41 */
2        3   180 DROP  ...  203.0.113.50    /* soc: brute_force 2026-12-21 18:47:40 */
```

What I took from it:

- **Two sensors, one incident.** The auth log and Suricata saw the same SSH attack from two directions. The engine blocked once and filed the second alert under the same playbook.
- **The scariest line was the success, not the guessing.** Six failures are noise; the login that worked afterwards is the incident. That is why "check for successful logins" is step 4 of the immediate actions and why the analyzer looks for it automatically.
- **Suricata does not care that the page did not exist.** The web-shell request got HTTP 404, and the alert still fired. The playbook's first question (did it succeed?) is answered by the web server's log, not the IDS.
- **fail2ban is faster than the lab's own test.** With `maxretry = 3`, fail2ban bans before the sixth attempt, so with fail2ban running, the lab's Task 5 never shows the analyzer's 5-failure alert in `auth.log` (Suricata still sees every SYN, because it captures before the firewall). And fail2ban banned attacker 3 after only **2** wrong passwords: for a non-existent user, sshd writes two matching lines per guess. The demo runs the main scenario before starting fail2ban, then shows fail2ban separately.

## 9. What I changed from the lab text, and why

| Lab text | Problem on Suricata 7.0.3 / fail2ban 1.0.2 / Ubuntu 24.04 | What I did |
| --- | --- | --- |
| `suricata --version` | Not an option: prints the usage screen | `suricata -V` |
| `fail2ban-client version` | Asks the running server; fails before fail2ban has started | `fail2ban-client -V` |
| Replace `suricata.yaml` with a 20-line file | Suricata refuses it: no `%YAML 1.1` header. With the header it still drops hundreds of defaults | Keep the stock file, add one `include:` line for [`soc-overrides.yaml`](config/soc-overrides.yaml) |
| `echo "include: .../custom.rules" >> suricata.yaml` | `include:` loads YAML *configuration*; Suricata tries to parse the rules as YAML and refuses to start | List `custom.rules` under `rule-files` |
| Redefine `vars` in an override | Replaces the whole block and drops `SSH_PORTS`, `HTTP_PORTS`... the bundled rules need | Not repeated; the stock `HOME_NET` is already the lab's value |
| `interface: eth0` | Most VMs call it `ens5`, `ens33`, `enp0s3`: Suricata captures nothing | Auto-detected from the default route |
| SSH rule with `flow:established` | Counts packets of a session, so one normal login fires it | Count SYNs (`flags:S,12`) to port 22 |
| Rules without `classtype` | Every alert arrives with severity 3 (lowest) | `classtype` + `priority` on each rule |
| rsyslog `auth.*` | Misses `authpriv` (sudo, su, PAM) | `auth,authpriv.*` |
| `chown $USER /opt/soc` then rsyslog writes there | rsyslog runs as `syslog`, cannot write into your folder; on 24.04+ AppArmor also blocks it, silently | Group `adm` setgid folder, pre-created log files, AppArmor local rule |
| fail2ban `logpath = /var/log/auth.log` | Ubuntu's package sets `backend = systemd`, which ignores logpath; 24.04+ may have no `auth.log` | `backend = auto` on the SOC's own `auth.log`; port from `sshd -T` |
| `ssh invalid_user@localhost` to test | Needs you to type passwords; and blocking `127.0.0.1` would cut the host off from itself | `simulate_attacks.sh` from separate namespaces with their own addresses; loopback is always allowlisted |
| `iptables -I INPUT -s IP -j DROP` | Mixes with UFW / fail2ban rules; `iptables -C` never matches a commented rule, so every alert added a duplicate (I hit this in the first live run: 4 rules for 2 IPs) | Own `SOC_BLOCK` chain; check by source with `iptables -S` |
| `<type>_<timestamp>.json` with seconds | Two alerts in one second overwrite each other | Microseconds + exclusive create |
| `monitor_alerts` processes everything every 30 s | Re-blocks and re-alerts on every pass after a restart | Processed alert IDs saved in `response_state.json` |

## 10. How I tested it

- **36 tests** ([`tests/test_soc.py`](tests/test_soc.py)): every counting rule of the analyzer (each guess once, `message repeated`, BatchMode sessions, sliding window, success after failures, `sshd-session`, RFC 3339 and IPv6, year rollover), Suricata grouping and bad lines, correlation, both sample logs, alert files never overwritten and webhook failure, `block_ip.sh` input validation (including `1.2.3.4; rm -rf /`), allowlist and dry run, a real iptables block that must be idempotent and must come off again, the tracker's lifecycle and deadlines, and every response-engine decision with a fake block script.
- Passed as root (35 + the real-iptables test) and as a normal user (35, iptables test skipped) on Python 3.13, plus `shellcheck` on every script and `rsyslogd -N1`, `suricata -T`, `fail2ban-client -t` on the configs.
- The **live run** above, in an Ubuntu 24.04 cloud container with Suricata 7.0.3 and fail2ban 1.0.2.
- **Not yet done:** running `setup_soc.sh --apply` and the demo on my own laptop (Ubuntu 25.10, sshd on 2222) and on the Al Nafi VM (Ubuntu 20.04, Suricata 6 there may differ). The Emerging Threats rule download was blocked in the container, so only the custom and bundled rules were loaded.

```bash
python3 -m pytest -q tests/
```

## 11. Troubleshooting

| Symptom | Check |
| --- | --- |
| `/opt/soc/logs/auth.log` stays empty | `ls -l /opt/soc/logs` (group `adm`, setgid?), `sudo aa-status \| grep rsyslog`, `sudo journalctl -u rsyslog` |
| Suricata writes no EVE file | `sudo suricata -T -c /etc/suricata/suricata.yaml`; `ip -br link` vs the interface in `/etc/suricata/soc-overrides.yaml`; `/opt/soc/logs/suricata.log` |
| Suricata alerts but severity is always low | Rules missing `classtype` / `priority` |
| fail2ban jail does not start | `sudo fail2ban-client -t`; the log file in `logpath` must exist |
| Nothing gets blocked | `response_actions.log` says why: allowlisted, below threshold, duplicate, rate-limited. `block_ip.sh` needs root |
| Locked yourself out | From the console: `sudo /opt/soc/scripts/unblock_ip.sh <your IP>`, then add it to `allowlist.txt` |

## 12. Takeaway

A SOC is not one tool, it is the hand-offs between tools. Each piece here is small; what made it work was agreeing on the interfaces (one report format, one alert format, one place for every decision) and making every automated action safe to repeat. The automation handles the first minute of an incident. The playbook makes sure the analyst asks the right question next: not "how many times did they try?" but "did they get in?"
