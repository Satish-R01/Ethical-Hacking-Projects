import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest

from seaware import analysis, cli, config, parser

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "simulation.csv")


@pytest.fixture
def cfg():
    return config.load()


def row(user="a@example.test", campaign="C1", dept="Sales", level="staff", trigger="urgency", opened=1, clicked=0, submitted=0, reported=0,
        stc=None, kind="link", targeting="generic", channel="email"):
    return {"campaign": campaign, "user": user, "dept": dept, "level": level, "template": "t", "trigger": trigger, "channel": channel,
            "attack_kind": kind, "targeting": targeting, "opened": opened, "clicked": clicked, "submitted": submitted, "reported": reported,
            "seconds_to_click": stc, "seconds_to_report": None}


def test_rates():
    rows = [row(clicked=1), row(user="b"), row(user="c", clicked=1, submitted=1), row(user="d", reported=1)]
    r = analysis.rate_by(rows, "dept")[0]
    assert r["sent"] == 4 and r["click_rate"] == 50.0 and r["submit_rate"] == 25.0 and r["report_rate"] == 25.0


def test_submit_scores_more_than_click(cfg):
    u = analysis.user_risk([row(user="s", clicked=1, submitted=1), row(user="c", clicked=1)], cfg)
    assert u[0]["user"] == "s" and u[0]["score"] > u[1]["score"]


def test_reporting_lowers_score_and_never_negative(cfg):
    u = analysis.user_risk([row(opened=0, reported=1)], cfg)[0]
    assert u["score"] == 0 and u["risk"] == "low"


def test_repeat_failure_multiplier(cfg):
    one = analysis.user_risk([row(clicked=1)], cfg)[0]["score"]
    two = analysis.user_risk([row(campaign="C1", clicked=1), row(campaign="C2", clicked=1)], cfg)[0]["score"]
    assert two > 2 * one


def test_role_weight(cfg):
    a = analysis.user_risk([row(user="a", level="staff", clicked=1)], cfg)[0]["score"]
    b = analysis.user_risk([row(user="b", level="exec", clicked=1)], cfg)[0]["score"]
    assert b > a


def test_reflex_click_counted(cfg):
    u = analysis.user_risk([row(clicked=1, stc=5), row(campaign="C2", clicked=1, stc=500)], cfg)[0]
    assert u["reflex_clicks"] == 1


def test_trend_change():
    rows = [row(campaign="C1", clicked=1), row(user="b", campaign="C1"), row(campaign="C2"), row(user="b", campaign="C2")]
    t = analysis.trend(rows)
    assert t[0]["click_change"] is None and t[1]["click_change"] == -50.0


def test_ceh_mapping(cfg):
    m = {x["kind"]: x for x in analysis.ceh_map([row(kind="voice", targeting="spear")], cfg)}
    assert "Vishing" in m["voice"]["technique"] and m["voice"]["mitre"] == "T1566.004" and "spear" in m


def test_bad_rows_and_missing_columns(tmp_path):
    p = tmp_path / "x.csv"
    p.write_text("campaign,user,dept,level,template,trigger,channel,attack_kind,opened,clicked,submitted,reported\n"
                 "C1,a,S,staff,t,urgency,email,link,1,0,1,0\nC1,b,S,staff,t,urgency,email,link,1,1,0,0\nC1,c,S,staff,t,urgency,email,link,x,0,0,0\n")
    rows, bad = parser.load(str(p))
    assert len(rows) == 1 and bad == 2           # submitted-without-click and non-numeric both rejected
    q = tmp_path / "y.csv"
    q.write_text("a,b\n1,2\n")
    with pytest.raises(ValueError):
        parser.load(str(q))


def test_sample_end_to_end(cfg, tmp_path):
    rows, bad = parser.load(SAMPLE)
    assert bad == 0
    res = analysis.analyze(rows, cfg)
    t = res["trend"]
    assert t[0]["click_rate"] > t[-1]["click_rate"] or len(t) < 3     # awareness improves over campaigns
    assert any(u["risk"] == "critical" for u in res["users"])
    assert res["actions"] and res["actions"][-1]["who"] == "everyone"
    assert cli.main([SAMPLE, "-o", str(tmp_path)]) in (0, 1)
    assert json.load(open(tmp_path / "report.json"))["org"]["emails"] == len(rows)
    assert (tmp_path / "report.html").exists() and (tmp_path / "users.csv").exists()


def test_cli_missing_file_columns(tmp_path):
    p = tmp_path / "z.csv"
    p.write_text("a\n1\n")
    assert cli.main([str(p), "-o", str(tmp_path)]) == 2
