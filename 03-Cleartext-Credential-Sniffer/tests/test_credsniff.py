import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
from credsniff import analyzer, cli, config, labgen, pcap, protocols, report, streams  # noqa: E402

SAMPLE = os.path.join(HERE, "samples", "lab-capture.pcap")


@pytest.fixture(scope="module")
def cfg():
    return config.load()


@pytest.fixture(scope="module")
def result(cfg):
    packets, skipped = pcap.read(SAMPLE)
    return analyzer.analyze(packets, cfg, skipped)


def get(result, proto, user=None):
    return [f for f in result["findings"] if f["proto"] == proto and (user is None or f["user"] == user)]


def test_sample_is_rebuilt_the_same(tmp_path):
    p = tmp_path / "x.pcap"
    labgen.build(str(p))
    a, _ = pcap.read(str(p))
    b, _ = pcap.read(SAMPLE)
    assert len(a) == len(b) == 174


def test_pcap_reader_rejects_junk(tmp_path):
    p = tmp_path / "junk.pcap"
    p.write_bytes(b"not a pcap file at all.....")
    with pytest.raises(pcap.PcapError):
        pcap.read(str(p))


def test_reassembly_fixes_order_and_retransmit():
    data, retrans, ooo = streams._assemble([(100, 1.0, b"hello "), (106, 2.0, b"world"), (100, 3.0, b"hello ")])
    assert data == b"hello world" and retrans == 1 and ooo == 0
    data, retrans, ooo = streams._assemble([(106, 1.0, b"world"), (100, 2.0, b"hello ")])
    assert data == b"hello world" and ooo == 1


def test_counts(result):
    s = result["summary"]
    assert s["credentials"] == 18 and s["valid"] == 10
    assert s["retransmits"] == 1 and s["out_of_order_streams"] >= 1
    assert s["guessing_runs"] == 1 and s["reused_passwords"] == 2


def test_telnet_chars_joined(result):
    f = get(result, "Telnet")[0]
    assert (f["user"], f["secret"], f["result"]) == ("root", "toor", "valid")
    assert "privileged account" in f["tags"] and f["severity"] == "Critical"


def test_http_form_split_out_of_order(result):
    f = get(result, "HTTP Form", "priya")[0]
    assert f["secret"] == "Summer2026!" and f["result"] == "valid"


def test_reuse_across_three_services(result):
    reused = {f["proto"] for f in result["findings"] if f["user"] == "priya" and "password reused" in f["tags"]}
    assert reused == {"FTP", "HTTP Form", "IMAP"}
    assert "T1110.004" in get(result, "IMAP")[0]["mitre"]


def test_ftp_guessing_then_success(result):
    ftp_admin = get(result, "FTP", "admin")
    assert sum(f["result"] == "failed" for f in ftp_admin) == 6
    win = [f for f in ftp_admin if f["result"] == "valid"][0]
    assert win["secret"] == "admin@123" and "online guessing" in win["tags"] and "T1110.001" in win["mitre"]


def test_smtp_auth_login_decoded(result):
    f = get(result, "SMTP")[0]
    assert (f["user"], f["secret"], f["result"]) == ("mailer", "Mail#Pass1", "valid")


def test_pop3_failed_and_basic_401(result):
    assert get(result, "POP3")[0]["result"] == "failed"
    assert get(result, "HTTP Basic", "guest")[0]["result"] == "failed"


def test_snmp_communities(result):
    comms = {f["secret"] for f in get(result, "SNMP")}
    assert comms == {"public", "private"}
    assert all("Module 04 - Enumeration" in f["ceh"] for f in get(result, "SNMP"))


def test_tls_is_ignored(result):
    assert all(f["port"] != 443 for f in result["findings"])


def test_masking(result):
    red = analyzer.redact(result)
    assert all("Summer2026!" not in json.dumps(f) for f in red["findings"])
    assert analyzer.mask("toor") == "t*** (4)"


def test_smtp_auth_plain_inline():
    conv = streams.Conversation("a", "b", 1, 25, 0.0, b"EHLO x\r\nAUTH PLAIN AHUAcA==\r\n", b"220 hi\r\n250 ok\r\n235 ok\r\n")
    c = protocols.smtp(conv)[0]
    assert (c["user"], c["secret"], c["result"]) == ("u", "p", "valid")


def test_host_scores(result):
    top = result["hosts"][0]
    assert top["score"] == 100 and top["level"] == "Critical"
    assert all(0 <= h["score"] <= 100 for h in result["hosts"])


def test_reports_and_cli(result, tmp_path):
    assert "Lab use only" in report.to_html(analyzer.redact(result))
    assert "HOST" in report.text(analyzer.redact(result))
    assert cli.main(["analyze", SAMPLE, "-o", str(tmp_path)]) == 1
    data = json.loads((tmp_path / "report.json").read_text())
    assert "Summer2026!" not in json.dumps(data)
    assert cli.main(["analyze", "missing.pcap"]) == 2
