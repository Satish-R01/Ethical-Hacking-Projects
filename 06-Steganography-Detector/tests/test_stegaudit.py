import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest

from stegaudit import cli, config, images, lsb, scanner, stats

S = os.path.join(os.path.dirname(__file__), "..", "samples")


@pytest.fixture(scope="module")
def cfg():
    return config.load()


def res(name, cfg):
    return scanner.scan_file(os.path.join(S, name), cfg)


def ids(r):
    return {f["id"] for f in r["findings"]}


def test_chi2_known_values():
    assert abs(stats.chi2_sf(3.841, 1) - 0.05) < 0.002
    assert abs(stats.chi2_sf(18.307, 10) - 0.05) < 0.002
    assert stats.chi2_sf(0, 5) == 1.0


def test_clean_files_have_no_findings(cfg):
    for n in ("logo_clean.bmp", "logo_clean.png", "photo_clean.jpg", "notes_clean.txt"):
        r = res(n, cfg)
        assert r["findings"] == [] and r["verdict"] == "clean", n


def test_lsb_text_in_bmp_found_and_extractable(cfg):
    r = res("report_lsb.bmp", cfg)
    assert "lsb_text" in ids(r) and r["verdict"] == "stego-confirmed"
    d = open(os.path.join(S, "report_lsb.bmp"), "rb").read()
    msg = lsb.extract(images.bmp_samples(d))
    assert msg.startswith(b"LAB NOTE") and b"10.10.10.5" in msg


def test_encrypted_lsb_caught_by_chi_square_only(cfg):
    r = res("chart_lsb.png", cfg)
    assert ids(r) == {"lsb_chi"}
    assert r["stats"]["leading_run"] >= 2


def test_trailer_and_signature(cfg):
    r = res("banner_trailer.png", cfg)
    assert {"trailer", "signature"} <= ids(r)
    assert any("zip" in f["title"] for f in r["findings"])
    assert "trailer" in ids(res("photo_trailer.jpg", cfg))


def test_private_png_chunk(cfg):
    r = res("icon_privchunk.png", cfg)
    assert any("stEg" in f["title"] for f in r["findings"])


def test_text_stego(cfg):
    assert ids(res("notes_zerowidth.txt", cfg)) == {"text_stego"}
    assert ids(res("notes_snow.txt", cfg)) == {"text_stego"}


def test_embed_extract_roundtrip_and_limits():
    cover = bytes(range(256)) * 20
    assert lsb.extract(lsb.embed(cover, b"hi there")) == b"hi there"
    assert lsb.extract(cover) is None
    with pytest.raises(ValueError):
        lsb.embed(b"\0" * 10, b"too long for this")


def test_unsupported_file_reports_error(cfg, tmp_path):
    p = tmp_path / "x.bin"
    p.write_bytes(b"\x00\x01\x02")
    r = scanner.scan_file(str(p), cfg)
    assert r["errors"] and r["verdict"] == "clean"


def test_mapping_on_every_finding(cfg):
    for r in scanner.scan_dir(S, cfg):
        for f in r["findings"]:
            assert f["ceh"].startswith("Module 06") and f["mitre"].startswith("T1027")


def test_cli_reports_and_extract(tmp_path, capsys):
    assert cli.main([S, "-o", str(tmp_path)]) == 1
    d = json.load(open(tmp_path / "report.json"))
    assert len(d) == 11 and (tmp_path / "report.html").exists()
    assert cli.main([os.path.join(S, "report_lsb.bmp"), "--extract"]) == 0
    assert "LAB NOTE" in capsys.readouterr().out
