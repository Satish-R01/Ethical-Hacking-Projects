import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from iotaudit import checks, cli, config, scoring  # noqa: E402
from iotaudit.firmware import Firmware, version_tuple  # noqa: E402

CFG = config.load()
SAMPLES = os.path.join(ROOT, "samples")


def fw(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return Firmware(str(tmp_path))


def ids(fs):
    return [f["id"] for f in fs]


def test_weak_and_empty_password(tmp_path):
    f = fw(tmp_path, {"etc/shadow": "root:%s:1\nbob::1\nok:%s:1\n" % (checks.lab_hash("admin"), checks.lab_hash("Str0ng-Unique-77"))})
    r = checks.accounts(f, CFG)
    assert len(r) == 2 and all(x["severity"] == "critical" for x in r)


def test_numeric_wordlist_entry_works(tmp_path):
    f = fw(tmp_path, {"etc/shadow": "u:%s:1\n" % checks.lab_hash("12345")})
    assert checks.accounts(f, CFG)


def test_commented_service_ignored(tmp_path):
    f = fw(tmp_path, {"etc/init.d/rcS": "# telnetd &\nftpd &\n"})
    r = checks.services(f, CFG)
    assert [x["title"] for x in r] == ["ftpd started at boot"]


def test_telnetd_is_critical(tmp_path):
    f = fw(tmp_path, {"etc/init.d/rcS": "telnetd -l /bin/login\n"})
    assert checks.services(f, CFG)[0]["severity"] == "critical"


def test_serial_shell_flagged_but_login_prompt_ok(tmp_path):
    assert checks.debug_interfaces(fw(tmp_path, {"etc/inittab": "ttyS0::respawn:/bin/sh\n"}), CFG)
    d = tmp_path / "b"
    d.mkdir()
    assert checks.debug_interfaces(fw(d, {"etc/inittab": "ttyS0::askfirst:/bin/login\n"}), CFG) == []


def test_secret_private_key_critical(tmp_path):
    f = fw(tmp_path, {"etc/k.pem": "-----BEGIN RSA PRIVATE KEY-----\nLAB\n"})
    assert checks.secrets(f, CFG)[0]["severity"] == "critical"


def test_secret_evidence_is_truncated(tmp_path):
    f = fw(tmp_path, {"etc/c.conf": "api_key=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n"})
    assert "..." in checks.secrets(f, CFG)[0]["evidence"]


def test_version_compare():
    assert version_tuple("1.24.1") < version_tuple("1.30.0")
    assert version_tuple("1.1.1k") >= version_tuple("1.1.1")
    assert not version_tuple("5.15.148") < version_tuple("4.9.0")


def test_outdated_components(tmp_path):
    f = fw(tmp_path, {"etc/versions.txt": "busybox 1.24.1\nopenssl 3.0.13\n"})
    r = checks.components(f, CFG)
    assert len(r) == 1 and "busybox" in r[0]["title"]


def test_cgi_command_injection_pattern(tmp_path):
    bad = fw(tmp_path, {"www/cgi-bin/p.sh": 'IP=$QUERY_STRING\nping -c1 $IP\n'})
    assert checks.web_cgi(bad, CFG)
    d = tmp_path / "ok"
    d.mkdir()
    assert checks.web_cgi(fw(d, {"www/cgi-bin/s.sh": "echo hello\n"}), CFG) == []


def test_update_script_checks(tmp_path):
    bad = fw(tmp_path, {"usr/sbin/update.sh": "wget --no-check-certificate http://x/fw\n"})
    r = checks.update_process(bad, CFG)
    assert r and r[0]["severity"] == "high"
    d = tmp_path / "g"
    d.mkdir()
    good = fw(d, {"usr/sbin/update.sh": "curl https://x/fw\nopenssl dgst -verify k.pub -signature s fw\n"})
    assert checks.update_process(good, CFG) == []


def test_permissions(tmp_path):
    f = fw(tmp_path, {"perms.txt": "-rw-rw-rw- 1 root root /etc/passwd\n-rwsr-xr-x 1 root root /usr/sbin/debugtool\n-rwsr-xr-x 1 root root /usr/bin/passwd\n"})
    r = checks.file_permissions(f, CFG)
    assert len(r) == 2


def test_tls_version_numbers_not_confused(tmp_path):
    ok = fw(tmp_path, {"etc/a.conf": "ssl_protocols = TLSv1.2 TLSv1.3\n"})
    assert checks.transport(ok, CFG) == []
    d = tmp_path / "w"
    d.mkdir()
    assert checks.transport(fw(d, {"etc/a.conf": "ssl_protocols TLSv1 TLSv1.1;\n"}), CFG)


def test_chain_bonus_and_cap(tmp_path):
    f = fw(tmp_path, {"etc/shadow": "u::1\n", "etc/init.d/rcS": "telnetd &\n"})
    s = scoring.summarize(f, checks.run_all(f, CFG), CFG)
    assert s["chains"] and s["score"] <= 100
    assert scoring.grade(0, CFG) == "A" and scoring.grade(99, CFG) == "F"


def test_sample_grades():
    res = cli.analyze(SAMPLES, CFG)
    g = {i["image"]: i["grade"] for i in res["images"]}
    assert g["lab-router-fw-1.0"] == "F" and g["lab-camera-fw-2.3"] == "D" and g["lab-hardened-fw-4.0"] == "A"
    hard = [i for i in res["images"] if i["grade"] == "A"][0]
    assert hard["findings"] == []


def test_cli_reports_and_exit(tmp_path):
    assert cli.main([SAMPLES, "-o", str(tmp_path)]) == 1
    data = json.load(open(tmp_path / "report.json"))
    assert len(data["images"]) == 3
    for n in ("report.html", "report.csv"):
        assert (tmp_path / n).exists()


def test_cli_bad_path(tmp_path):
    assert cli.main([str(tmp_path / "missing"), "-o", str(tmp_path)]) == 2
