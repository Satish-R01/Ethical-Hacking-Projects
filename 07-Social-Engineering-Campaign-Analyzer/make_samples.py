"""Builds a fake phishing-simulation export (3 campaigns, 60 invented staff). Domain example.test, no real people."""
import csv
import random

random.seed(7)
DEPTS = {"Finance": 8, "HR": 6, "IT": 8, "Sales": 14, "Support": 12, "Engineering": 8, "Management": 4}
FIRST = ["Asha", "Ravi", "Meera", "Karan", "Neha", "Imran", "Divya", "Sanjay", "Pooja", "Arjun", "Isha", "Vikram", "Tara", "Rohit", "Anita"]
LAST = ["Rao", "Shah", "Iyer", "Khan", "Das", "Nair", "Gupta", "Joshi", "Menon", "Sinha"]
users = []
n = 0
for d, c in DEPTS.items():
    for _ in range(c):
        n += 1
        name = "%s %s" % (FIRST[n % len(FIRST)], LAST[(n * 3) % len(LAST)])
        level = "exec" if d == "Management" else "it_admin" if d == "IT" and random.random() < .5 else "finance" if d == "Finance" else "staff"
        users.append({"user": "u%02d.%s@example.test" % (n, name.split()[0].lower()), "name": name, "dept": d, "level": level,
                      "susc": {"Finance": .42, "HR": .35, "IT": .18, "Sales": .45, "Support": .38, "Engineering": .15, "Management": .4}[d] + random.uniform(-.1, .12)})
# repeat offenders and champions
for u in users[:4]:
    u["susc"] = .95
for u in users[-5:]:
    u["susc"] = .03
    u["reporter"] = True

CAMPAIGNS = [
    ("C1-Oct", "2026-10-06", "Parcel delivery failed", "curiosity", "email", "link", 1.0, "generic"),
    ("C1-Oct", "2026-10-06", "Password expires today", "urgency", "email", "link", 1.25, "generic"),
    ("C2-Nov", "2026-11-03", "CEO: urgent wire request", "authority", "email", "link", 1.1, "spear"),
    ("C2-Nov", "2026-11-03", "Bonus payout list", "reward", "email", "attachment", 1.3, "generic"),
    ("C3-Dec", "2026-12-01", "Bank SMS: account blocked", "fear", "sms", "link", 0.9, "generic"),
    ("C3-Dec", "2026-12-01", "IT helpdesk callback", "authority", "voice", "voice", 0.7, "spear"),
]
rows = []
for ci, camp in enumerate(CAMPAIGNS):
    campaign, date, tpl, trig, ch, kind, strength, targeting = camp
    cno = ["C1-Oct", "C2-Nov", "C3-Dec"].index(campaign)
    for u in users:
        # each user gets one of the two templates of the campaign
        if (users.index(u) + ci) % 2:
            continue
        learn = 1 - 0.18 * cno          # awareness training between campaigns
        p_click = max(0.01, min(.97, u["susc"] * strength * learn * (1.15 if targeting == "spear" else 1)))
        opened = random.random() < .93
        clicked = opened and random.random() < p_click
        submitted = clicked and random.random() < (.75 if u["susc"] > .9 else .4)
        reported = (random.random() < (.9 if u.get("reporter") else .06 + .05 * cno)) and (not submitted or random.random() < .1)
        rows.append({"campaign": campaign, "date": date, "user": u["user"], "dept": u["dept"], "level": u["level"],
                     "template": tpl, "trigger": trig, "channel": ch, "attack_kind": kind, "targeting": targeting,
                     "opened": int(opened), "clicked": int(clicked), "submitted": int(submitted), "reported": int(reported),
                     "seconds_to_click": random.randint(8, 900) if clicked else "",
                     "seconds_to_report": random.randint(60, 3600) if reported else ""})
with open("samples/simulation.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)
print(len(rows), "rows,", len(users), "users")
