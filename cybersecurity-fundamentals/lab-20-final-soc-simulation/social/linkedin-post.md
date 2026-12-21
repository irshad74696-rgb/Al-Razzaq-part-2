🛡️ I built a small Security Operations Centre on one Linux machine, then attacked it from two other machines to see what it would catch.

📡 Detect: Suricata with my own rules for SSH brute force, port scans and web-shell requests, plus a Python analyzer reading the auth log. Both sensors fed one report, correlated by attacker IP.

⚡ Respond: a response engine read each alert, blocked the attacker on every port with iptables, raised an alert and opened the matching incident response playbook. From alert to blocked IP: 0.1 seconds, against a 15-minute deadline in the playbook. Afterwards, both attackers' requests simply timed out.

🚨 Escalate: after six wrong passwords, the attacker's seventh try worked on a weak test account. The analyzer spotted the successful login from the same IP and raised the incident from HIGH to CRITICAL on its own. Six failed logins are noise. The one that worked is the incident.

🔧 What the lab text didn't tell me: the Suricata config as written wouldn't even load, rsyslog was silently blocked from writing its logs by AppArmor, and my first blocking script added duplicate firewall rules on every alert. Finding and fixing those was most of the learning.

📋 Every block, alert and playbook step is logged with a timestamp, so the incident has its own audit trail. 36 automated tests, all passing.

This was the final lab of my cybersecurity foundations track. Scripts, configs, playbooks and the full write-up are on my GitHub: https://github.com/irshad74696-rgb

#CyberSecurity #SOC #SOCAnalyst #Suricata #IncidentResponse #BlueTeam #ThreatDetection #Linux #Python #OpenToWork
