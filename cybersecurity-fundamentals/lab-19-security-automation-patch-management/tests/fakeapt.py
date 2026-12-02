#!/usr/bin/env python3
"""Stand-in for apt, apt-get, apt-mark, dpkg, dpkg-query and unattended-upgrade.

The tests symlink this file under each of those names in a temporary bin/
folder at the front of PATH, so the real scripts run unchanged against a
small fake package database instead of the machine's own.

State lives in $FAKE_APT_DIR:
  installed.tsv   name<TAB>version
  available.tsv   name<TAB>suites<TAB>version     (suites like "jammy-updates,jammy-security")
  calls.log       one line per invocation, so tests can check what was run
Set FAKE_APT_FAIL=<tool name> to make that tool exit 100.
"""

import os
import sys

STATE = os.environ["FAKE_APT_DIR"]
tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]


def load(name):
    path = os.path.join(STATE, name)
    if not os.path.exists(path):
        return []
    with open(path) as f:
        return [l.rstrip("\n").split("\t") for l in f if l.strip()]


def installed():
    return {n: v for n, v in load("installed.tsv")}


def save_installed(pkgs):
    with open(os.path.join(STATE, "installed.tsv"), "w") as f:
        for n in sorted(pkgs):
            f.write(f"{n}\t{pkgs[n]}\n")


def upgradable(security_only=False):
    inst = installed()
    out = []
    for name, suites, version in load("available.tsv"):
        if name in inst and inst[name] != version:
            if security_only and "-security" not in suites:
                continue
            out.append((name, suites, version, inst[name]))
    return out


def apply(security_only):
    inst = installed()
    for name, _suites, version, _old in upgradable(security_only):
        inst[name] = version
    save_installed(inst)


with open(os.path.join(STATE, "calls.log"), "a") as f:
    f.write(" ".join([tool] + args) + "\n")

if os.environ.get("FAKE_APT_FAIL") == tool:
    print(f"E: {tool}: simulated failure", file=sys.stderr)
    sys.exit(100)

simulate = "-s" in args or "--dry-run" in args
words = [a for a in args if not a.startswith("-") and "=" not in a]

if tool == "apt" and words[:1] == ["list"]:
    print("Listing...")
    for name, suites, version, old in upgradable():
        print(f"{name}/{suites} {version} amd64 [upgradable from: {old}]")
elif tool == "apt-get":
    action = next((w for w in words if w in ("update", "upgrade", "autoremove", "autoclean", "install")), None)
    if action == "update":
        print("Hit:1 http://archive.example/ubuntu jammy InRelease\nReading package lists...")
    elif action == "upgrade":
        pending = upgradable()
        for name, suites, version, old in pending:
            print(f"Inst {name} [{old}] ({version} Fake:{suites} [amd64])")
        print(f"{len(pending)} upgraded, 0 newly installed, 0 to remove and 0 not upgraded.")
        if not simulate:
            apply(security_only=False)
    elif action == "autoremove":
        if simulate:
            print("Remv old-kernel-modules [1.0]")
    elif action == "install":
        print("Setting up", " ".join(words[1:]))
elif tool == "unattended-upgrade":
    pending = upgradable(security_only=True)
    print("Allowed origins are: o=Ubuntu,a=jammy-security")
    print("Packages that will be upgraded: " + " ".join(p[0] for p in pending))
    if not simulate:
        apply(security_only=True)
elif tool == "dpkg-query":
    fmt = args[args.index("-f") + 1] if "-f" in args else ""
    for n, v in sorted(installed().items()):
        prefix = "ii \t" if fmt.startswith("${db:Status-Abbrev}") else ""
        print(f"{prefix}{n}\t{v}")
elif tool == "dpkg" and "--get-selections" in args:
    for n in sorted(installed()):
        print(f"{n}\t\t\t\t\tinstall")
elif tool == "apt-mark":
    if "showmanual" in args:
        print("\n".join(sorted(installed())[:2]))
else:
    print(f"fakeapt: unhandled {tool} {args}", file=sys.stderr)
    sys.exit(2)
