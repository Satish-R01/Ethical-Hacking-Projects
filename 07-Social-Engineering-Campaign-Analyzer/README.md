# 07 - Social Engineering Campaign Analyzer

CEH teaches that people are the easiest target: phishing, spear phishing, vishing and smishing all work because someone trusts a message. Companies test this with phishing simulations. This tool reads the saved results of such a simulation (who opened, clicked, typed a password, or reported the mail), and turns them into a human risk picture: which triggers work best on staff, which departments and people are most at risk, whether training is helping, and what to do next.

Everything runs offline on a CSV that `make_samples.py` generates (60 invented staff at `example.test`, 3 campaigns). It sends no emails and contacts nobody.

## What it does

- Rates (click, submit, report) per campaign, trigger (urgency, authority, curiosity, reward, fear), channel (email, SMS, voice) and department.
- Per-person risk score: opened/clicked/submitted add points, reporting removes points, x1.5 for every extra campaign failed (repeat offender), x1.3 to x1.5 for finance, executives and IT admins. Levels low, medium, high, critical.
- Reflex clicks: clicks within 30 seconds of delivery.
- Department view with a resilience ratio (report rate divided by click rate) and an alert when click rate is above the limit.
- Trend across campaigns with the change in click rate, so you can see if awareness training works.
- CEH and MITRE mapping of every attack kind (link phishing, attachment, vishing, smishing, spear phishing) with its own click rate.
- Organisation human risk index (0-100) with a grade, and an action list: P1 coaching for critical people, P2 training for high risk and alert departments, P3 advice for the worst trigger.
- Output: terminal summary, JSON, CSV of users and HTML report. Exit code 1 when the organisation click rate is above the limit.
- Input checks: missing columns stop the run, rows with impossible values (submitted without a click, non-numeric flags) are counted and skipped.

## Architecture

- `seaware/parser.py`: CSV loader and validation.
- `seaware/analysis.py`: rates, user risk, department risk, trend, CEH mapping, actions.
- `seaware/report.py`: JSON, CSV, HTML. `seaware/cli.py`: command line.
- `config.yaml`: points, multipliers, thresholds, CEH/MITRE mapping, advice per trigger.
- `make_samples.py`: builds the fake export.

## How to run

```bash
git clone https://github.com/Satish-R01/Ethical-Hacking-Projects.git
cd Ethical-Hacking-Projects/07-Social-Engineering-Campaign-Analyzer
pip install -r requirements.txt
python -m seaware samples/simulation.csv -o output
```

## Output on the sample

```
180 emails (0 bad rows): click 30.0%, submit 18.3%, report 16.7%  -> human risk index 56, grade F
Trend: C1-Oct 31.7%  C2-Nov 40.0%  C3-Dec 18.3%
Worst triggers: reward 43.3%, curiosity 36.7%, urgency 26.7%
Departments by risk:
  Finance      click  50.0%  report   4.2%  avg risk  60.1  ALERT
  Support      click  41.7%  report  11.1%  avg risk  37.8  ALERT
  Sales        click  40.5%  report   9.5%  avg risk  36.7  ALERT
  HR           click  27.8%  report   0.0%  avg risk  29.0
Top people:
  u01.ravi@example.test            Finance    score 100 critical
  u03.karan@example.test           Finance    score 100 critical
  u23.pooja@example.test           Sales      score 100 critical
  u37.sanjay@example.test          Support    score 100 critical
  u04.neha@example.test            Finance    score 100 critical
Actions: 18 (P1 5)
```

## What I learned

- November was the worst month because the CEO wire request and the bonus attachment use authority and reward, the strongest triggers; December improved after training even with SMS and voice attacks.
- A few repeat offenders and the Finance team make most of the risk, so targeted coaching beats a company-wide lecture.
- The report rate matters as much as the click rate: a person who reports a phish turns a victim into a sensor.

## Limitations

- Needs a simulation export with the listed columns; each platform exports slightly differently.
- Scores are lab sample weights, not a standard. Tune `config.yaml`.
- Small groups (one or two people per department) give noisy rates.

## Next steps

- Add confidence intervals for small teams, a per-template difficulty rating and an HTML bar chart.

## Tests

```bash
python -m pytest -q
```
11 tests: rates, submit vs click score, reporting lowers score, repeat multiplier, role weight, reflex clicks, trend, CEH mapping, bad rows and missing columns, end to end on the sample, CLI errors.

## Please read
Lab use only (permission ke bina use mat karo). This tool only analyses saved results of an authorised awareness simulation. Do not run phishing tests on people without written approval from the organisation, and do not use these scores to punish individuals; they are for training. All names and addresses in the samples are fake.

Satish R - https://www.linkedin.com/in/cybersatish
