# Playbook: Port Scan / Reconnaissance

| | |
| --- | --- |
| Type | Network service discovery |
| Severity | Medium; High if followed by an attack on a discovered service |
| MITRE ATT&CK | T1046 Network Service Discovery |
| Detected by | Suricata SID 1000003 (10+ SYNs from one IP within 10 seconds) |
| Automated by | `response_engine.py`: Immediate Actions steps 1-3 |

A scan on its own is noise on any internet-facing host. What matters is what
the scanner found and whether the same IP comes back to use it.

## Response Steps

### Immediate Actions (0-30 min)
1. Verify alert authenticity
2. Identify source IP address
3. Block IP
4. Check whether the same IP triggered any other alert

### Investigation (30-120 min)
1. List which ports the scan touched and which of them are open
2. Close or firewall any service that should not be reachable
3. Check whether the IP belongs to a known research scanner

### Recovery (2-4 hours)
1. Record the exposed services in the incident notes
2. Close the incident, or escalate it into the matching attack playbook

## Commands

```bash
IP=203.0.113.50
jq -r "select(.event_type==\"alert\" and .src_ip==\"$IP\") | [.timestamp,.dest_port,.alert.signature] | @tsv" \
   /opt/soc/logs/suricata-eve.json | sort | uniq -c | sort -rn | head
sudo ss -tlnp        # what is actually listening
```
