# Sample output: vulnerability report

This is real output from the Vulnerability Remediation Tracker, summarised in a readable form. It shows what the tool produces and what a person would do with it.

- **Command run:** `python tracker.py sample_requirements.txt --owners owners.json` on **2026-12-17**
- **Input:** `sample_requirements.txt`, which deliberately lists old package versions so there is something to find
- **Owners:** the team names in `owners.json` are made up for the demo
- **Full data:** [`sample-output/vulnerability_report.csv`](sample-output/vulnerability_report.csv)

## Headline numbers

- **6 packages** checked, **121 rows** in the raw report
- After removing duplicate records of the same CVE, there are **69 distinct vulnerabilities** (see "What I noticed" below)
- **5 Critical** findings are due within 7 days (**2026-12-24**) and affect two packages: Django and PyYAML

## Findings by severity

| Severity | Fix within | Raw rows | Distinct vulnerabilities |
|---|---|---|---|
| Critical | 7 days | 5 | 5 |
| High | 30 days | 24 | 24 |
| Moderate | 90 days | 34 | 34 |
| Low | 180 days | 6 | 6 |
| Unknown | 30 days | 52 | 0 |
| **Total** | | **121** | **69** |

## By package

| Package | Version checked | Distinct vulnerabilities | Worst severity | Owner | Earliest due | Newest fixed version listed |
|---|---|---|---|---|---|---|
| django | 2.2.10 | 39 | Critical | Web Platform Team | 2026-12-24 | 6.1.3 |
| pyyaml | 5.3 | 2 | Critical | Security Engineering | 2026-12-24 | 5.4 |
| urllib3 | 1.24.1 | 13 | High | Integrations Team | 2027-01-16 | 2.8.0 |
| jinja2 | 2.10 | 6 | High | Security Engineering | 2027-01-16 | 3.1.6 |
| requests | 2.19.0 | 5 | High | Integrations Team | 2027-01-16 | 2.33.0 |
| flask | 0.12.2 | 4 | High | Web Platform Team | 2027-01-16 | 3.1.3 |

"Newest fixed version listed" is the highest fixed version that appears in any of the package's advisories. It is a guide, not a recommendation: several advisories list one fix per release branch (for example Django 4.2, 5.2 and 6.0), so the right target is the latest release on a branch the project can actually move to.

## Critical findings (due 2026-12-24)

| Package | Version | CVE | Issue | Fixed in | Owner |
|---|---|---|---|---|---|
| django | 2.2.10 | CVE-2022-28346 | SQL Injection in Django | 2.2.28, 3.2.13, 4.0.4 | Web Platform Team |
| django | 2.2.10 | CVE-2022-28347 | SQL Injection in Django | 2.2.28, 3.2.13, 4.0.4 | Web Platform Team |
| django | 2.2.10 | CVE-2025-64459 | Django vulnerable to SQL injection via _connector keyword argument in QuerySet and Q objects. | 5.2.8, 5.1.14, 4.2.26 | Web Platform Team |
| pyyaml | 5.3 | CVE-2020-14343 | Improper Input Validation in PyYAML | 5.4 | Security Engineering |
| pyyaml | 5.3 | CVE-2020-1747 | Improper Input Validation in PyYAML | 5.3.1 | Security Engineering |

## What I would do with this report

1. **Start with the five Critical findings.** Django has SQL injection issues and PyYAML has input-validation issues. Raise them with the owners now, since the deadline is seven days away.
2. **Upgrade whole packages instead of fixing one CVE at a time.** Every package here is many years out of date, and a single upgrade clears most of its findings. Django alone accounts for more than half of the distinct vulnerabilities.
3. **Plan the Django move carefully.** Jumping from 2.2 to a current release is a major upgrade and needs testing. In a real project this is the item that would need a TPM-style plan with milestones.
4. **Check the proxy and redirect issues in `requests` and `urllib3`** if the application uses an authenticated proxy. The `requests` item is CVE-2023-32681, which has its own [sample advisory](../ADVISORY-CVE-2023-32681.md).
5. **Re-run the scan after each upgrade** and confirm the findings disappear, which closes the loop.

## What I noticed about the tool's own output

Reading the real output showed three limits worth recording:

- **The same vulnerability can appear twice.** All **52** rows marked `UNKNOWN` describe a CVE that is already listed with a severity. OSV holds a GitHub (GHSA) record and a PyPA (PYSEC) record for the same issue, and only the GHSA record carries a severity label. The raw row count (121) therefore overstates the work: there are 69 distinct vulnerabilities, and none of them is genuinely unrated.
- **Raw counts should be de-duplicated by CVE.** A report that says 121 open findings sends the wrong message to leadership. This is the first improvement I would make (see below).
- **A listed vulnerability is not proof of exploitability.** The report says a vulnerable version is present. Whether it can be exploited in a real application depends on how the library is used, and the tool does not judge that.

## Next improvements suggested by this run

- Merge records that share a CVE (keeping the one with a severity) so each issue is counted once.
- Show one recommended upgrade target per package instead of a list of fixed versions for every branch.
- Add each CVE's exploit status (for example CISA's Known Exploited Vulnerabilities list) so actively exploited issues rise to the top.
