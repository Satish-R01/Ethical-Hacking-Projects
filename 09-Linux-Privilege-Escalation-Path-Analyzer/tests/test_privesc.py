import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from privesc import checks, cli, config, scoring  # noqa: E402

CFG = config.load()
SAMPLE = os.path.join(ROOT, "samples", "enum.json")


def host(**kw):
    h = {"host": "t", "user": "u", "kernel": "6.1.0", "groups": [], "suid": [], "sudo": [], "capabilities": [], "cron": [],
         "writable_path_dirs": [], "files": {}, "history_hints": [], "nfs_exports": []}
    h.update(kw)
    return h


def test_standard_suid_ignored_gtfo_flagged_odd_reviewed():
    f = checks.suid(host(suid=["/usr/bin/passwd", "/usr/bin/find", "/opt/x/mytool"]), CFG)
    assert [x["id"] for x in f] == ["PE-SUID", "PE-SUID-ODD"]


def test_sudo_all_and_nopasswd_bin():
    f = checks.sudo(host(sudo=["(ALL) ALL", "(root) NOPASSWD: /usr/bin/vim /etc/x", "(root) /usr/bin/systemctl status x"]), CFG)
    assert {x["id"] for x in f} == {"PE-SUDO-ALL", "PE-SUDO-BIN"} and len(f) == 2


def test_capability_versioned_binary_name():
    f = checks.capabilities(host(capabilities=["/usr/bin/python3.8 = cap_setuid+ep", "/usr/bin/ping = cap_net_raw+ep"]), CFG)
    assert len(f) == 1 and f[0]["effort"] == "low"


def test_cron_needs_root_and_writable():
    bad = {"file": "f", "runs_as": "root", "script": "/a.sh", "script_mode": "-rwxrwxrwx", "script_owner": "x"}
    good = {"file": "f", "runs_as": "root", "script": "/b.sh", "script_mode": "-rwxr-xr-x", "script_owner": "root"}
    assert len(checks.cron(host(cron=[bad, good]), CFG)) == 1


def test_file_perms_and_groups_and_nfs_and_history():
    h = host(files={"/etc/passwd": "-rw-rw-rw-", "/etc/shadow": "-rw-r--r--"}, groups=["docker"], nfs_exports=["/s *(rw,no_root_squash)", "/t *(ro,root_squash)"], history_hints=["mysql -pFAKE"])
    ids = [x["id"] for fn in (checks.file_perms, checks.groups, checks.nfs, checks.history) for x in fn(h, CFG)]
    assert sorted(ids) == ["PE-CREDS", "PE-GROUP", "PE-NFS", "PE-PASSWD", "PE-SHADOW"]


def test_kernel_ranges():
    assert checks.kernel(host(kernel="4.4.0"), CFG)
    assert not checks.kernel(host(kernel="4.8.3"), CFG)
    assert [x["vector"] for x in checks.kernel(host(kernel="5.10.50"), CFG)][0].startswith("Kernel 5.10.50 matches Dirty Pipe")
    assert not checks.kernel(host(kernel="6.1.0"), CFG)


def test_scoring_orders_and_caps():
    paths = checks.run_all(host(suid=["/usr/bin/find"], sudo=["(ALL) ALL"], groups=["docker"]), CFG)
    s = scoring.host_summary(host(), paths, CFG)
    assert s["score"] <= 100 and s["paths"][0]["score"] >= s["paths"][-1]["score"] and s["level"] == "critical"


def test_clean_host_scores_zero():
    s = scoring.host_summary(host(), checks.run_all(host(), CFG), CFG)
    assert s["score"] == 0 and s["level"] == "clean"


def test_sample_end_to_end(tmp_path):
    res = cli.analyze(SAMPLE, CFG)
    by = {h["host"]: h for h in res["hosts"]}
    assert by["lab-hardened04"]["level"] == "clean" and by["lab-web01"]["level"] == "critical"
    assert cli.main([SAMPLE, "-o", str(tmp_path)]) == 1
    assert json.load(open(tmp_path / "report.json"))["total_paths"] == res["total_paths"]
    assert (tmp_path / "report.html").exists() and (tmp_path / "fixes.md").exists()


def test_bad_input_exit_2(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("{nope")
    assert cli.main([str(p), "-o", str(tmp_path)]) == 2
