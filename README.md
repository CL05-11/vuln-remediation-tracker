# Vulnerability Remediation Tracker

A small Python command-line tool that checks a project's third-party libraries for known security
vulnerabilities, ranks each finding by severity, gives it an **owner** and a **fix-by date**, and writes a
report that a team can track.

```
requirements.txt  ->  look up each package in OSV.dev  ->  rank by severity  ->  assign owner + deadline  ->  CSV report (+ optional Slack summary)
```

## Why I created this project

I work in security risk and vulnerability management. At ZEMA I scanned systems with Tenable, ranked findings by
severity, worked with technical owners on fixes, and tracked each one to closure. Product security teams do the same
kind of work for software: they track vulnerabilities in the libraries their products depend on, set deadlines for
upgrades, and report on progress.

I wanted a small project of my own that shows that whole process in code, from finding a problem to reporting on it,
and that I could understand and explain completely.

## The idea behind it

**Finding a vulnerability is not the same as fixing it.** Most software is built on other people's code, and new
vulnerabilities in that code appear all the time. A scanner can produce a long list, but a list alone doesn't get anything fixed.
Fixes stall when nobody knows what is most urgent, nobody clearly owns the work, and there is no deadline.

The tool follows a simple lifecycle, and each step answers one of those problems:

| Question | What the tool does |
|---|---|
| What is affected? | Checks every pinned package version against the OSV vulnerability database |
| What is most urgent? | Ranks each finding as Critical, High, Moderate, Low or Unknown |
| Who fixes it? | Assigns an owner team from `owners.json` |
| By when? | Sets a deadline from a simple policy (below) |
| Where do we stand? | Writes a CSV report and a short summary anyone can read |
| Does it stay up to date? | A GitHub Actions workflow runs it every week |

| Severity | Fix within |
|---|---|
| Critical | 7 days |
| High | 30 days |
| Moderate | 90 days |
| Low | 180 days |
| Unknown | 30 days (needs a person to triage it) |

These deadlines are a reasonable starting policy, not an industry rule. An organization would set its own.

## How to run it

You need Python 3.9 or newer and an internet connection (the tool queries OSV.dev).

```bash
# 1. Create and switch on a virtual environment (keeps packages separate from the rest of your computer)
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

# 2. Install the one dependency
python -m pip install -r requirements.txt

# 3. Run it on the sample file
python tracker.py sample_requirements.txt --owners owners.json
```

It prints a summary by severity and writes `vulnerability_report.csv` with these columns:
`package, version, vuln_id, cve, severity, summary, fixed_in, owner, due_date, status`.

Use `python -m pip` (not just `pip`) so the packages go into the same Python that runs the tool.

Options:

| Option | What it does |
|---|---|
| `--owners owners.json` | Map package names to owner teams; `default` covers everything else |
| `--out report.csv` | Choose the report file name |
| `--slack` | Post the summary to Slack (needs the `SLACK_WEBHOOK_URL` environment variable) |

`sample_requirements.txt` deliberately lists old versions with known vulnerabilities (for example
`requests==2.19.0`) so the tool has something to find. Do not use those versions in real projects.

Slack is optional. Keep the webhook URL out of the code:

```bash
export SLACK_WEBHOOK_URL="https://hooks.slack.com/services/..."
python tracker.py sample_requirements.txt --slack
```

## How I built it, step by step

1. **Defined the workflow first**: read packages, look up vulnerabilities, rank, assign, report.
2. **Parsed the requirements file** (`parse_requirements`), keeping only exact `name==version` lines.
3. **Queried the OSV API** (`query_osv`), including paging through long result lists.
4. **Turned each record into a finding** with a severity, CVE ID and fixed version (`get_severity`, `get_cve`,
   `get_fixed_versions`).
5. **Added owners and deadlines** (`build_rows`) using the severity policy above.
6. **Wrote the outputs** (`write_csv`, `summarize`, `post_slack`) so the results are readable by non-programmers.
7. **Wrapped it in a command-line interface** (`main`) with options.
8. **Wrote unit tests** that fake the OSV API, so they run offline.
9. **Automated it** with a scheduled GitHub Actions workflow.

## The code, and why each choice

### Libraries

| Library | Used for | Why this one |
|---|---|---|
| `requests` (the only third-party package) | Sending queries to OSV and posting to Slack | Simple and widely used; much easier to read than Python's built-in HTTP tools |
| `argparse` | Command-line options and `--help` | Built into Python, no extra install |
| `csv` | The report file | CSV opens in Excel or Google Sheets, so it can be shared with people who don't code |
| `json` | Reading the owners file | Built in; an easy format for a non-programmer to edit |
| `re` | Matching `name==version` lines | One pattern is clearer than manual string splitting |
| `datetime` | Calculating due dates | Built in; avoids date arithmetic mistakes |
| `collections.Counter` | Counting findings per severity | Short and readable |
| `unittest` and `unittest.mock` | Tests with a fake API | Built in, so there is nothing extra to install |

I kept third-party packages to one on purpose: fewer dependencies mean a smaller attack surface, which matters for a
security tool.

### Data source: OSV.dev

OSV is free, needs no API key, and combines several advisory sources (including GitHub advisories and the Python
advisory database). You query it with an exact package name and version, so you get only the vulnerabilities that
apply to that version. Searching the NVD instead requires matching vendor and product names, which is less precise
for libraries.

### Functions

| Function | What it does | Why it is written this way |
|---|---|---|
| `parse_requirements` | Reads pinned packages, skips comments and unpinned lines | Only an exact version tells you whether a vulnerability applies; skipped lines are reported so nothing is silently ignored |
| `query_osv` | Asks OSV about one package version | Loops over result pages so long lists are not cut off |
| `get_severity` | Maps an advisory to Critical, High, Moderate, Low or Unknown | Uses the advisory's own label and marks missing ones `UNKNOWN` instead of guessing |
| `get_cve` / `get_fixed_versions` | Pull the CVE ID and the version that fixes it | Tells the owner exactly what to upgrade to |
| `build_rows` | Combines everything into one row per finding | Sorts by severity so the worst items are first; records failed lookups instead of hiding them |
| `write_csv` / `summarize` | Write the report and the text summary | One output for tracking, one for a quick read |
| `post_slack` | Sends the summary to Slack | Optional, so the tool works without any Slack setup |
| `main` | Reads options, runs the steps | Returns exit code 2 if any lookup failed, so automation can notice |

### Tests

`test_tracker.py` has 7 tests that check the parser, severity mapping, CVE and fixed-version extraction, owner and due-date
assignment, result paging, the empty-result case and the summary. They replace the OSV API with a fake one, so they run
offline in about a second:

```bash
python -m unittest -v
```

### Automation

`.github/workflows/scan.yml` runs the tests and a scan every Monday (and on demand from the Actions tab), then saves
the CSV as a downloadable artifact. GitHub Actions is free for public repositories and needs no server.

## Sample output

I ran the tool on `sample_requirements.txt` and saved the results in the `docs` folder:

- [`docs/SAMPLE-REPORT.md`](docs/SAMPLE-REPORT.md): a readable summary of the run, with severity counts, a breakdown by package, the Critical findings and what I would do next
- [`docs/sample-output/vulnerability_report.csv`](docs/sample-output/vulnerability_report.csv): the full CSV the tool produced
- [`docs/ADVISORY-CVE-2023-32681.md`](docs/ADVISORY-CVE-2023-32681.md): a sample customer-facing security advisory I wrote for one of the CVEs the tool found in `requests`

Reading that output showed me that the same vulnerability can appear twice (once as a GitHub record with a severity and once as a PyPA record without one), so the raw row count overstates the work. Merging those records is my first planned improvement.

## Design decisions and limits

- **Severity comes from the advisory's label.** If a record has no label it is marked `UNKNOWN` for a person to triage.
- **Only pinned dependencies** (`==`) are checked, because the exact version decides whether a vulnerability applies.
- **PyPI only** for now.
- **No memory between runs.** Status is always "Open", so the tool can't yet tell you what was fixed.
- **It reports risk, it does not fix anything.** A person still has to upgrade and test.
- **A vulnerability being listed does not mean your code is exploitable.** It means the vulnerable code is present.
  Judging real-world impact is a separate step this tool does not attempt.

## Ideas for next steps

- **Merge duplicate records** that share a CVE, so each vulnerability is counted once.
- **Automatically report on High and Critical findings.** After the main report is generated, the tool would pick out the High and Critical items and write a focused remediation report for each owner team. Each entry would list what is affected, the version to upgrade to, the due date, and suggested steps (upgrade, test, re-scan), so the most urgent work arrives ready to act on.
- **Remember history** (a small SQLite database) so findings can be marked fixed or accepted, and so I can measure
  time-to-fix and flag overdue items.
- **Compute CVSS scores** from the vector string for records without a label.
- **Prioritize with exploit data**, such as CISA's Known Exploited Vulnerabilities list and EPSS scores, so a finding being actively exploited jumps to the top.
- **Accept an SBOM** (CycloneDX or SPDX) as input instead of only `requirements.txt`.
- **Support other ecosystems** (npm, Go, Maven) that OSV already covers.
- **Open tickets** in Jira or ServiceNow for Critical and High findings, with the owner and due date filled in.
- **Build a dashboard** from the CSV (for example in Power BI) to show trends in security debt.
- **Send an alert when an item passes its due date.**

## Note on how it was built

I built this with AI assistance (Claude) and reviewed, ran and can explain the code.
