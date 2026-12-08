# SentryLab

SentryLab is a local incident-response lab built with Flask and SQLite. It records authentication and authorization events, runs detection rules, and groups related alerts into cases. Each finding cites numbered audit entries that you can inspect in the timeline and export with the case report.

## Run locally

Use Python 3.10 or later with SQLite JSON functions available through Python’s `sqlite3` module.

```sh
git clone https://github.com/saibshuvro/sentrylab-incident-response.git
cd sentrylab-incident-response/sentrylab
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

In Windows PowerShell, create the environment with `py -3 -m venv .venv` and activate it with `.\.venv\Scripts\Activate.ps1`. Run the install and startup commands from the same `sentrylab/` directory.

Open [http://127.0.0.1:5050](http://127.0.0.1:5050). The first start creates `sentrylab/instance/sentrylab.db` relative to the repository root and seeds two local demo accounts. Subsequent starts reopen that database. Use the published credentials only for this loopback lab.

| Account | Demo password | Access |
| --- | --- | --- |
| `admin` | `Admin#Lab2024` | Administration and Security operations |
| `jdoe` | `Analyst#Lab2024` | Standard user area |

From the activated environment in `sentrylab/`, run `python qa_smoke.py` to exercise the app with temporary databases. The suite runs independently of the development server.

## Investigate one case

1. Start with a fresh database and sign in as `admin`.
2. Open **Security operations → Scenarios** and run **Administrative surface sweep** once. This generates synthetic audit records for `jdoe`.
3. Open **Incidents** and select the critical `jdoe` case labeled **Simulated**. `PRIV-001` flags a refused administrative request. `PRIV-002` groups the repeated refusals across restricted paths into a higher-severity finding.
4. In **Findings**, follow a numbered citation under `PRIV-002` to its highlighted timeline row. Check the actor, blocked outcome, request, and **Simulated** source.
5. Open **Evidence integrity** and select **Verify chain now**. A fresh run shows **Verified**. Return to the case and select **Export Markdown**.

[Read the exported example report](docs/examples/administrative-surface-sweep.md). The screenshot shows the finding and the cited rows from the same run.

![SentryLab PRIV-002 finding and cited timeline rows labeled Simulated](docs/examples/administrative-surface-sweep.png)

## Design

- **Authorization.** Flask enforces the role boundary before calling protected views. A refusal records a numbered event, so a reviewer can trace the decision from the response to the log.
- **Audit integrity.** Each row commits to its predecessor in a hash-linked, tamper-evident log. SQLite serializes the head read and append in one short write transaction. Verification establishes internal consistency. The lab keeps the head in the same database, so detecting a consistent rewrite or tail truncation would require an independent record of that head.
- **Rule evaluation.** Detection runs after the audit append commits. Rules use event timestamps and cite their inputs. Case reports distinguish cited evidence from nearby activity and scope impact to the case account or cited origin activity.

See [Architecture and rule reference](docs/architecture.md) for the module map and design limits, and [QA and troubleshooting](docs/qa.md) for reset instructions and checks.

## Project credit

The repository is maintained by [Saib Shuvro](https://github.com/saibshuvro). The implementation covers the Flask role boundary, SQLite audit log, detection and incident correlation, and evidence-linked reports.
