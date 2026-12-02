"""Tests for the security automation and patch management lab.

Run from the lab folder:
    python3 -m pytest -q tests/

apt, apt-get, dpkg and unattended-upgrade are replaced by tests/fakeapt.py,
so nothing on the machine is updated and no root is needed. The PowerShell
tests run only when pwsh is installed.
"""

import datetime as dt
import json
import os
import shutil
import subprocess
import sys

import pytest

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(LAB, "scripts")
TESTS = os.path.join(LAB, "tests")
sys.path.insert(0, SCRIPTS)

import apt_utils  # noqa: E402
import patch_manager  # noqa: E402
import system_monitor  # noqa: E402

FAKE_TOOLS = ["apt", "apt-get", "apt-mark", "dpkg", "dpkg-query", "unattended-upgrade"]

INSTALLED = {"openssl": "3.0.2-0ubuntu1.15", "curl": "7.81.0-1ubuntu1.16",
             "linux-image-generic": "5.15.0.125.123", "vim": "2:8.2.3995-1ubuntu2.20",
             "tzdata": "2024a-0ubuntu0.22.04", "bash": "5.1-6ubuntu1.1"}
AVAILABLE = [("openssl", "jammy-updates,jammy-security", "3.0.2-0ubuntu1.18"),
             ("curl", "jammy-security", "7.81.0-1ubuntu1.18"),
             ("linux-image-generic", "jammy-updates,jammy-security", "5.15.0.130.128"),
             ("vim", "jammy-updates", "2:8.2.3995-1ubuntu2.21"),
             ("tzdata", "jammy-updates", "2024b-0ubuntu0.22.04"),
             ("bash", "jammy", "5.1-6ubuntu1.1")]


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """A fake package database and a PATH where apt & co. are fakeapt.py."""
    state = tmp_path / "apt"
    state.mkdir()
    (state / "installed.tsv").write_text("".join(f"{n}\t{v}\n" for n, v in INSTALLED.items()))
    (state / "available.tsv").write_text("".join("\t".join(a) + "\n" for a in AVAILABLE))
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in FAKE_TOOLS:
        os.symlink(os.path.join(TESTS, "fakeapt.py"), bindir / tool)
    env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "FAKE_APT_DIR": str(state),
        "SECAUTO_ALLOW_NONROOT": "1",
        "XDG_STATE_HOME": str(tmp_path / "state"),
        "REBOOT_REQUIRED_FILE": str(tmp_path / "reboot-required"),
        "LOCK_FILE": str(tmp_path / "lock"),
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)

    class Fake:
        dir = tmp_path

        @staticmethod
        def installed():
            return dict(l.split("\t") for l in (state / "installed.tsv").read_text().splitlines())

        @staticmethod
        def calls():
            p = state / "calls.log"
            return p.read_text().splitlines() if p.exists() else []

        @staticmethod
        def run(script, *args, **env):
            e = dict(os.environ, **env)
            return subprocess.run([os.path.join(SCRIPTS, script), *args], capture_output=True, text=True, env=e)

        @staticmethod
        def reboot_flag(*pkgs):
            (tmp_path / "reboot-required").write_text("*** System restart required ***\n")
            (tmp_path / "reboot-required.pkgs").write_text("".join(p + "\n" for p in pkgs))

    return Fake


# ---------------------------------------------------------------- apt parsing
def test_parse_upgradable_flags_security_and_reboot():
    text = ("Listing...\n"
            "openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]\n"
            "vim/jammy-updates 2:8.2.3995-1ubuntu2.21 amd64 [upgradable from: 2:8.2.3995-1ubuntu2.20]\n"
            "libsecurity-foo/jammy-updates 1.1 all [upgradable from: 1.0]\n"
            "linux-image-generic/jammy-security 5.15.0.130.128 amd64 [upgradable from: 5.15.0.125.123]\n"
            "WARNING: apt does not have a stable CLI interface.\n")
    pkgs = {p["name"]: p for p in apt_utils.parse_upgradable(text)}
    assert set(pkgs) == {"openssl", "vim", "libsecurity-foo", "linux-image-generic"}
    assert pkgs["openssl"]["security"] and pkgs["openssl"]["current_version"] == "3.0.2-0ubuntu1.15"
    assert not pkgs["vim"]["security"]
    assert not pkgs["libsecurity-foo"]["security"], "the word 'security' in a package name is not a security update"
    assert pkgs["linux-image-generic"]["reboot_likely"] and not pkgs["vim"]["reboot_likely"]


def test_logging_falls_back_when_var_log_is_not_writable(tmp_path, monkeypatch):
    monkeypatch.setattr(apt_utils, "STATE_DIR", str(tmp_path / "state"))
    logger, path = apt_utils.setup_logging("t", str(tmp_path / "nope" / "deeper" / "x.log"))
    logger.info("hello")
    assert path == str(tmp_path / "state" / "x.log") and "hello" in open(path).read()


# -------------------------------------------------------------- Bash scripts
def test_bash_scripts_pass_shellcheck():
    if not shutil.which("shellcheck"):
        pytest.skip("shellcheck not installed")
    r = subprocess.run(["shellcheck", "-x", "common.sh", "system-update.sh", "security-update.sh", "run_lab.sh"],
                       cwd=SCRIPTS, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_system_update_upgrades_everything_and_logs(fake):
    log = fake.dir / "su.log"
    r = fake.run("system-update.sh", LOG_FILE_OVERRIDE=str(log))
    assert r.returncode == 0, r.stdout + r.stderr
    inst = fake.installed()
    assert inst["openssl"] == "3.0.2-0ubuntu1.18" and inst["vim"] == "2:8.2.3995-1ubuntu2.21"
    text = log.read_text()
    assert "5 package(s) to upgrade" in text and "Upgrade completed" in text
    assert "System cleanup completed" in text and "No reboot required" in text
    assert text.splitlines()[0].startswith("[20") and "[INFO]" in text
    assert any("autoremove" in c for c in fake.calls()) and any("autoclean" in c for c in fake.calls())


def test_system_update_dry_run_changes_nothing(fake):
    r = fake.run("system-update.sh", "--dry-run", LOG_FILE_OVERRIDE=str(fake.dir / "su.log"))
    assert r.returncode == 0
    assert fake.installed() == INSTALLED
    assert "Dry run: not installing anything" in r.stdout
    assert "autoremove would remove 1 package(s)" in r.stdout


def test_system_update_stops_when_apt_update_fails(fake):
    r = fake.run("system-update.sh", LOG_FILE_OVERRIDE=str(fake.dir / "su.log"), FAKE_APT_FAIL="apt-get")
    assert r.returncode == 2 and "apt-get update failed" in r.stdout
    assert fake.installed() == INSTALLED


def test_system_update_reports_reboot(fake):
    fake.reboot_flag("linux-image-5.15.0-130-generic", "libc6")
    r = fake.run("system-update.sh", LOG_FILE_OVERRIDE=str(fake.dir / "su.log"))
    assert "Reboot required (by: libc6 linux-image-5.15.0-130-generic)" in r.stdout


def test_system_update_refuses_real_run_without_root(fake):
    if os.geteuid() == 0:
        pytest.skip("running as root")
    r = fake.run("system-update.sh", SECAUTO_ALLOW_NONROOT="0")
    assert r.returncode == 1 and "needs root" in r.stderr


def test_security_update_installs_only_security(fake):
    log = fake.dir / "sec.log"
    r = fake.run("security-update.sh", LOG_FILE_OVERRIDE=str(log))
    assert r.returncode == 0, r.stdout + r.stderr
    inst = fake.installed()
    assert inst["openssl"] == "3.0.2-0ubuntu1.18" and inst["curl"] == "7.81.0-1ubuntu1.18"
    assert inst["vim"] == INSTALLED["vim"] and inst["tzdata"] == INSTALLED["tzdata"], "non-security left alone"
    text = log.read_text()
    assert "3 security update(s) pending" in text
    assert "openssl 3.0.2-0ubuntu1.15 -> 3.0.2-0ubuntu1.18" in text
    assert "Installed 3 security update(s); none left pending" in text


def test_security_update_dry_run(fake):
    r = fake.run("security-update.sh", "--dry-run", LOG_FILE_OVERRIDE=str(fake.dir / "sec.log"))
    assert r.returncode == 0 and fake.installed() == INSTALLED
    assert any(c.startswith("unattended-upgrade --dry-run") for c in fake.calls())


def test_security_update_flags_install_failure(fake):
    r = fake.run("security-update.sh", LOG_FILE_OVERRIDE=str(fake.dir / "sec.log"),
                 FAKE_APT_FAIL="unattended-upgrade")
    assert r.returncode == 3 and "unattended-upgrade failed" in r.stdout


def test_scripts_wait_for_each_other(fake):
    """While one run holds the lock, a second one gives up instead of running apt in parallel."""
    holder = subprocess.Popen(["flock", str(fake.dir / "lock"), "sleep", "3"])
    try:
        import time
        time.sleep(0.5)
        r = fake.run("security-update.sh", LOG_FILE_OVERRIDE=str(fake.dir / "sec.log"), LOCK_WAIT="1")
        assert r.returncode == 4 and "holds" in r.stdout
    finally:
        holder.wait()


# ------------------------------------------------------------ system monitor
NOW = dt.datetime(2026, 12, 2, 12, 0, 0)


def test_failed_logins_counts_each_attempt_once():
    lines = [
        "2026-12-02T02:14:00.1+05:00 h sshd[10]: Invalid user bob from 203.0.113.45 port 1",
        "2026-12-02T02:14:00.2+05:00 h sshd[10]: Failed password for invalid user bob from 203.0.113.45 port 1 ssh2",
        "2026-12-02T02:14:05.1+05:00 h sshd[11]: pam_unix(sshd:auth): authentication failure; rhost=203.0.113.45  user=root",
        "2026-12-02T02:14:05.2+05:00 h sshd[11]: Failed password for root from 203.0.113.45 port 2 ssh2",
        "2026-12-02T02:14:09.2+05:00 h sshd[11]: Failed password for root from 203.0.113.45 port 2 ssh2",
        "2026-12-02T04:00:00.0+05:00 h sshd-session[20]: Invalid user deploy from 198.51.100.7 port 3",
        "2026-12-02T10:15:40.0+05:00 h sudo[30]: pam_unix(sudo:auth): authentication failure; user=irshadali",
        "2026-12-02T10:15:52.0+05:00 h sudo[30]: irshadali : 1 incorrect password attempt ; TTY=pts/1",
        "2026-12-02T11:40:09.0+05:00 h su[40]: pam_unix(su:auth): authentication failure; logname=irshadali uid=1000 euid=0 tty=/dev/pts/2 ruser=irshadali rhost=  user=root",
        "2026-12-02T08:02:11.0+05:00 h sshd[50]: Accepted publickey for irshadali from 192.168.1.20 port 5 ssh2",
    ]
    r = system_monitor.count_failed_logins(lines, None, NOW)
    assert r["by_kind"] == {"ssh_failed": 3, "ssh_invalid_user": 1, "sudo_failed": 1, "local_failed": 1}
    assert r["total"] == 6
    assert r["top_ips"][0] == ("203.0.113.45", 3)
    assert dict(r["top_users"])["root"] == 3


def test_failed_logins_time_window_and_classic_timestamps():
    lines = ["Nov 30 02:00:00 h sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2",
             "Dec  2 09:00:00 h sshd[2]: Failed password for root from 203.0.113.9 port 2 ssh2",
             "2026-12-02T11:00:00.0+05:00 h sshd[3]: Failed password for root from 203.0.113.9 port 3 ssh2"]
    assert system_monitor.count_failed_logins(lines, NOW - dt.timedelta(hours=24), NOW)["total"] == 2
    # A "Dec 31" line read on 1 January belongs to last year, not the future.
    jan = dt.datetime(2027, 1, 1, 0, 30)
    assert system_monitor.parse_timestamp("Dec 31 23:59:00 h x", jan).year == 2026


def test_monitor_end_to_end_with_sample_log(fake, tmp_path):
    out = tmp_path / "reports"
    code = system_monitor.main(["--auth-log", os.path.join(LAB, "samples", "auth-sample.log"), "--hours", "0",
                                "--output-dir", str(out), "--log-file", str(tmp_path / "mon.log"),
                                "--disk-warn", "100", "--disk-crit", "100"])
    report = json.load(open(next(out.glob("security_report_*.json"))))
    checks = report["checks"]
    assert checks["failed_logins"]["total"] == 30 and checks["failed_logins"]["status"] == "CRITICAL"
    assert checks["failed_logins"]["top_ips"][0] == ["203.0.113.45", 24]
    assert checks["disk_usage"]["status"] == "OK"
    assert checks["system_updates"]["upgradable"] == 5 and checks["system_updates"]["security"] == 3
    assert report["overall_status"] == "CRITICAL" and code == 2
    assert oct(os.stat(next(out.glob("*.json"))).st_mode & 0o777) == "0o640"


def test_monitor_disk_thresholds(fake, tmp_path):
    m = system_monitor.SystemSecurityMonitor(output_dir=str(tmp_path), log_file=str(tmp_path / "m.log"),
                                             disk_warn=0, disk_crit=100)
    m.check_disk_usage()
    assert m.report["checks"]["disk_usage"]["status"] == "WARNING"
    m.disk_crit = 0
    m.check_disk_usage()
    assert m.report["checks"]["disk_usage"]["status"] == "CRITICAL"


def test_monitor_survives_a_missing_auth_log(fake, tmp_path):
    m = system_monitor.SystemSecurityMonitor(auth_log=str(tmp_path / "missing.log"), refresh=False,
                                             output_dir=str(tmp_path), log_file=str(tmp_path / "m.log"))
    m.run_all_checks()
    assert m.report["checks"]["failed_logins"]["status"] == "UNKNOWN"
    assert m.report["checks"]["system_updates"]["status"] == "WARNING"  # the other checks still ran


# ------------------------------------------------------------- patch manager
def manager(fake, **kw):
    return patch_manager.PatchManager(str(fake.dir / "backups"), log_file=str(fake.dir / "pm.log"), **kw)


def test_snapshot_contents_and_manifest(fake):
    snap = manager(fake).create_system_snapshot()
    files = set(os.listdir(snap))
    assert {"package-selections.txt", "package-versions.tsv", "apt-manual.txt", "apt-held.txt",
            "configs.tar.gz", "manifest.json"} <= files
    manifest = json.load(open(os.path.join(snap, "manifest.json")))
    assert manifest["sha256"]["package-versions.tsv"] == patch_manager.sha256(os.path.join(snap, "package-versions.tsv"))
    assert "openssl\t3.0.2-0ubuntu1.15" in open(os.path.join(snap, "package-versions.tsv")).read()


def test_snapshot_retention(fake):
    pm = manager(fake, keep=2)
    for _ in range(4):
        pm.create_system_snapshot()
    assert len(pm.list_snapshots()) == 2


def test_categorize_updates():
    pkgs = apt_utils.parse_upgradable(
        "openssl/jammy-security 2 amd64 [upgradable from: 1]\n"
        "vim/jammy-updates 2 amd64 [upgradable from: 1]\n"
        "linux-image-generic/jammy-updates,jammy-security 2 amd64 [upgradable from: 1]\n")
    cats = patch_manager.PatchManager.categorize_updates(pkgs)
    assert cats["counts"] == {"total": 3, "security": 2, "regular": 1}
    assert [p["name"] for p in cats["regular"]] == ["vim"]
    assert cats["reboot_likely"] == ["openssl", "linux-image-generic"]


def test_security_only_cycle(fake):
    pm = manager(fake)
    assert pm.run_patch_cycle(security_only=True) == 0
    inst = fake.installed()
    assert inst["curl"] == "7.81.0-1ubuntu1.18" and inst["vim"] == INSTALLED["vim"]
    report = json.load(open(sorted((fake.dir / "backups" / "reports").glob("*.json"))[-1]))
    assert report["mode"] == "security-only" and report["success"] is True
    assert {i["name"] for i in report["installed"]} == {"openssl", "curl", "linux-image-generic"}
    assert report["still_pending_security"] == [] and report["still_pending_total"] == 2
    # The snapshot was taken before anything changed.
    snap_versions = open(os.path.join(report["snapshot"], "package-versions.tsv")).read()
    assert "curl\t7.81.0-1ubuntu1.16" in snap_versions


def test_full_cycle_and_rollback_plan(fake, capsys):
    pm = manager(fake)
    assert pm.run_patch_cycle(security_only=False) == 0
    assert fake.installed()["vim"] == "2:8.2.3995-1ubuntu2.21"
    cmds = pm.rollback_plan("latest")
    assert len(cmds) == 1 and cmds[0].startswith("sudo apt-get install --allow-downgrades")
    assert "openssl=3.0.2-0ubuntu1.15" in cmds[0] and "bash=" not in cmds[0]


def test_dry_run_cycle_installs_nothing(fake):
    assert manager(fake, dry_run=True).run_patch_cycle(security_only=False) == 0
    assert fake.installed() == INSTALLED
    assert any(c.startswith("apt-get") and " -s " in f" {c} " and "upgrade" in c for c in fake.calls())


def test_failed_install_is_reported(fake, monkeypatch):
    monkeypatch.setenv("FAKE_APT_FAIL", "")
    pm = manager(fake)
    os.environ["FAKE_APT_FAIL"] = "unattended-upgrade"  # undone by the fixture's monkeypatch
    assert pm.run_patch_cycle(security_only=True) == 1
    report = json.load(open(sorted((fake.dir / "backups" / "reports").glob("*.json"))[-1]))
    assert report["success"] is False and report["installed"] == []


def test_no_snapshot_means_no_patching(fake, monkeypatch):
    pm = manager(fake)
    monkeypatch.setattr(pm, "create_system_snapshot", lambda: None)
    assert pm.run_patch_cycle(security_only=True) == 2
    assert fake.installed() == INSTALLED


def test_patch_manager_cli_refuses_without_root(monkeypatch, capsys):
    monkeypatch.setattr(apt_utils, "is_root", lambda: False)
    assert patch_manager.main(["--security-only"]) == 3
    assert "needs root" in capsys.readouterr().err


# -------------------------------------------------------------- PowerShell
needs_pwsh = pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh not installed")


def pwsh(tmp_path, *args):
    return subprocess.run(["pwsh", "-NoProfile", "-File", os.path.join(SCRIPTS, "windows-patch-sim.ps1"),
                           "-LogFile", str(tmp_path / "win.log"), "-NoDelay", *args],
                          capture_output=True, text=True, timeout=120)


@needs_pwsh
def test_pwsh_all_updates_no_failures(tmp_path):
    r = pwsh(tmp_path, "-FailureRate", "0", "-Seed", "19")
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.load(open(next(tmp_path.glob("windows_patch_report_*.json")), encoding="utf-8-sig"))
    assert report["Available"] == 9 and report["Installed"] == 9 and report["RestartRequired"] is True


@needs_pwsh
def test_pwsh_security_only_and_severity(tmp_path):
    r = pwsh(tmp_path, "-SecurityOnly", "-MinimumSeverity", "Important", "-FailureRate", "0")
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.load(open(next(tmp_path.glob("windows_patch_report_*.json")), encoding="utf-8-sig"))
    assert report["Installed"] == 4 and report["Skipped"] == 5
    assert all(u["IsSecurityUpdate"] for u in report["Updates"] if u["Status"] == "Installed")


@needs_pwsh
def test_pwsh_failures_set_exit_code(tmp_path):
    r = pwsh(tmp_path, "-FailureRate", "100")
    assert r.returncode == 1 and "Retry at the next maintenance window" in (tmp_path / "win.log").read_text()
