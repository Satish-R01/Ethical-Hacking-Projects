import json, os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from mobsast import analyzer, cli, config

APP = os.path.join(ROOT, "samples", "lab-app")
CFG = config.load()


def findings():
    return cli.run(APP, CFG)[0]


def of(rule):
    return [f for f in findings() if f["rule"] == rule]


def test_manifest_flags():
    pkg, f = analyzer.analyze_manifest(os.path.join(APP, "AndroidManifest.xml"), CFG)
    assert pkg == "com.lab.notes"
    assert {"MA01", "MA02", "MA03", "MA04", "MA05", "MA12"} <= {x["rule"] for x in f}


def test_launcher_and_private_activity_not_flagged():
    objs = {f["object"] for f in of("MA03")}
    assert "com.lab.notes.MainActivity" not in objs and "com.lab.notes.SettingsActivity" not in objs


def test_protected_receiver_not_flagged():
    assert "com.lab.notes.BootReceiver" not in {f["object"] for f in of("MA03")}


def test_exported_service_provider_and_deeplink():
    objs = {f["object"] for f in of("MA03")}
    assert {"com.lab.notes.SyncService", "com.lab.notes.NotesProvider", "com.lab.notes.WebViewActivity"} <= objs


def test_network_config():
    f = [x for x in findings() if x["object"] == "network_security_config.xml"]
    assert len(f) == 2


def test_hardcoded_secrets_count_and_not_echoed():
    s = of("MA06")
    assert len(s) == 2
    assert "LAB_FAKE_KEY" not in json.dumps(findings())


def test_http_url_constant_not_a_secret():
    assert all("BASE" not in x["detail"] for x in of("MA06"))


def test_crypto_tls_storage_log():
    assert len(of("MA07")) == 2 and len(of("MA09")) >= 2
    assert len(of("MA10")) == 1 and len(of("MA11")) == 1


def test_safe_file_clean():
    assert analyzer.analyze_source(os.path.join(APP, "src/com/lab/notes/Safe.java"), CFG) == []


def test_chain_bonus_on_webview():
    wv = of("MA08")[0]
    assert wv["score"] == 65 and "labnotes://" in wv["detail"]
    assert [x for x in of("MA03") if x["object"].endswith("WebViewActivity")][0]["score"] == 65


def test_missing_manifest(tmp_path):
    assert cli.main([str(tmp_path)]) == 3


def test_cli_exit_and_reports(tmp_path):
    assert cli.main([APP, "-o", str(tmp_path)]) == 2
    d = json.loads((tmp_path / "report.json").read_text())
    assert d["meta"]["package"] == "com.lab.notes"
    assert (tmp_path / "report.html").exists() and (tmp_path / "findings.csv").exists()
