🤖 Can machine learning catch an attacker in your logs? I tested it against plain statistics and simple rules, on the same 1,050 log lines.

The data: a week of normal office activity, plus 50 suspicious events. Two brute-force bursts, SQL injection, malware, privilege escalation, and a few threats with no obvious keyword at all. I also slipped in routine lines that only sound scary, like "Scheduled malware scan completed".

📊 Statistics: failed logins per user, IPs above mean + 2 standard deviations, accounts active after hours. It found both brute-force bursts (12 and 7 attempts) with zero false positives.

🚨 Real-time rules: a Python monitor that follows the log like tail -f, reads only new lines and raises LOW / MEDIUM / HIGH alerts within 3 seconds, plus a repeat-offender alert when one IP keeps coming back.

🌲 Machine learning: an Isolation Forest (no labels) and a Random Forest (labelled), both tested on a fresh log they had never seen. With no labels at all, the Isolation Forest flagged 47 of 50 threats. It also raised 59 false alarms, which is why I stopped trusting its 94% "accuracy".

The lesson I won't forget: my model learned WHEN, not WHAT. Most attacks in the training data happened at night, so it called a daytime SQL injection "normal" and the nightly antivirus job a "threat". Four times more, and more varied, examples raised its recall from 0.80 to 0.98. Precision and recall on unseen data told me the truth; accuracy didn't.

Every method has a blind spot the others cover. That's why real SIEMs layer them.

Scripts, 22 tests and the full write-up are on my GitHub: https://github.com/irshad74696-rgb

#CyberSecurity #MachineLearning #ThreatDetection #Python #ScikitLearn #SOC #BlueTeam #AnomalyDetection #OpenToWork
