import json
import os

import pytest

from labrecon import core, cvedb, enum, fingerprint, reporting, safety, scanner
from labrecon.cli import main
from labrecon.lab import Lab

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module")
def lab():
    with Lab() as l:
        yield l


@pytest.fixture(scope="module")
def config():
    cfg = core.load_config(os.path.join(HERE, "config.yaml"))
    cfg["scan"]["ports"] = "1"  # replaced per test
    return cfg


def lab_ports(lab):
    return ",".join(str(p) for p in lab.ports.values())


def test_parse_ports_range_and_list():
    assert scanner.parse_ports("80,22,100-102") == [22, 80, 100, 101, 102]


def test_parse_ports_bad_range():
    with pytest.raises(ValueError):
        scanner.parse_ports("200-100")


def test_parse_ports_out_of_range():
    with pytest.raises(ValueError):
        scanner.parse_ports("70000")


def test_version_tuple():
    assert cvedb.version_tuple("7.2p2") == (7, 2, 2)


def test_in_range_boundaries():
    assert cvedb.in_range("2.4.49", "2.4.49", "2.4.50")
    assert not cvedb.in_range("2.4.50", "2.4.49", "2.4.50")
    assert not cvedb.in_range("2.4.48", "2.4.49", "2.4.50")


def test_cve_lookup_sorted_by_cvss():
    db = cvedb.CVEDatabase.load(os.path.join(HERE, "samples", "cve_sample.json"))
    hits = db.lookup("openssh", "7.2p2")
    assert [h["cve"] for h in hits] == ["CVE-2016-6210", "CVE-2018-15473"]


def test_cve_lookup_patched_version_is_clean():
    db = cvedb.CVEDatabase.load(os.path.join(HERE, "samples", "cve_sample.json"))
    assert db.lookup("apache", "2.4.58") == []
    assert db.lookup("", "") == []


@pytest.mark.parametrize("banner,product,version", [
    (b"220 (vsFTPd 2.3.4)\r\n", "vsftpd", "2.3.4"),
    (b"SSH-2.0-OpenSSH_7.2p2 Ubuntu\r\n", "openssh", "7.2p2"),
    (b"220 mail ESMTP Exim 4.87\r\n", "exim", "4.87"),
    (b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n", "apache", "2.4.49"),
    (b"redis_version:4.0.9\r\n", "redis", "4.0.9"),
])
def test_fingerprint(banner, product, version):
    fp = fingerprint.identify(banner)
    assert fp["product"] == product and fp["version"] == version


def test_fingerprint_unknown():
    assert fingerprint.identify(b"hello")["service"] == "unknown"


def test_safety_blocks_non_loopback():
    with pytest.raises(safety.OutOfScope):
        safety.check_target("8.8.8.8")


def test_safety_allows_loopback():
    assert safety.check_target("127.0.0.1") == "127.0.0.1"


def test_lab_refuses_other_host():
    with pytest.raises(ValueError):
        Lab(host="0.0.0.0")


def test_scan_finds_all_lab_ports(lab):
    found = scanner.scan_ports("127.0.0.1", sorted(lab.ports.values()))
    assert found == sorted(lab.ports.values())


def test_scan_closed_port():
    assert scanner.scan_ports("127.0.0.1", [1], timeout=0.2) == []


def test_banner_grab_ssh(lab):
    data = scanner.grab_banner("127.0.0.1", lab.ports["ssh"])
    assert data.startswith(b"SSH-2.0-OpenSSH_7.2p2")


def test_banner_grab_http_probe(lab):
    data = scanner.grab_banner("127.0.0.1", lab.ports["http"])
    assert b"Apache/2.4.49" in data


def test_enum_checks(lab):
    assert enum.ftp_anonymous("127.0.0.1", lab.ports["ftp"])["id"] == "ftp-anon"
    assert enum.smtp_vrfy("127.0.0.1", lab.ports["smtp"])["id"] == "smtp-vrfy"
    assert enum.http_methods("127.0.0.1", lab.ports["http"])["id"] == "http-methods"
    assert enum.redis_noauth("127.0.0.1", lab.ports["redis"])["id"] == "redis-noauth"


def test_enum_returns_none_when_closed():
    assert enum.ftp_anonymous("127.0.0.1", 1, wait=0.2) is None


def test_full_scan_findings(lab, config):
    report = core.run_scan("127.0.0.1", config, base_dir=HERE, ports=lab_ports(lab))
    ids = {f["id"] for f in report["findings"]}
    assert report["summary"]["open_ports"] == 7
    assert {"CVE-2011-2523", "ftp-anon", "redis-noauth", "exposed-telnet"} <= ids
    sev = [core.SEV_ORDER[f["severity"]] for f in report["findings"]]
    assert sev == sorted(sev)


def test_findings_have_mapping(lab, config):
    report = core.run_scan("127.0.0.1", config, base_dir=HERE, ports=lab_ports(lab))
    for f in report["findings"]:
        assert f["ceh"].startswith("Module") and f["mitre"].startswith("T")
        assert f["evidence"] and f["risk"] and f["fix"]


def test_scan_refuses_public_ip(config):
    with pytest.raises(safety.OutOfScope):
        core.run_scan("1.1.1.1", config, base_dir=HERE)


def test_severity_from_cvss():
    assert core.severity_from_cvss(9.8) == "critical"
    assert core.severity_from_cvss(5.3) == "medium"
    assert core.severity_from_cvss(2.0) == "low"


def test_reports_written(lab, config, tmp_path):
    report = core.run_scan("127.0.0.1", config, base_dir=HERE, ports=lab_ports(lab))
    jp, hp = reporting.write_all(report, str(tmp_path))
    assert json.load(open(jp))["target"] == "127.0.0.1"
    page = open(hp, encoding="utf-8").read()
    assert "Tester: Satish R (github.com/Satish-R01)" in page
    assert "MITRE ATT&amp;CK" in page


def test_cli_scan_refuses_public(capsys):
    assert main(["scan", "8.8.8.8"]) == 2
    assert "refused" in capsys.readouterr().err
