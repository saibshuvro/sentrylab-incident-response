# SentryLab Teammate Installation and Run Guide

This guide takes a teammate from a downloaded ZIP to a verified SentryLab demonstration. Follow the steps in order. No database server, JavaScript runtime, or frontend build is required.

---

## 1. What you need

Before starting, confirm that the computer has:

- Python 3.10 or newer.
- Internet access for the first dependency installation.
- A terminal application.
- A modern browser.
- Permission to create files in the extracted project folder.

SentryLab uses Flask and SQLite. SQLite support is included with normal Python installations.

### Check the Python version

macOS or Linux:

```bash
python3 --version
```

Windows PowerShell:

```powershell
py --version
```

The result must be Python 3.10 or later. Python 3.9 and older cannot run the project because the source uses modern type-hint syntax.

If several Python versions are installed, explicitly select a 3.10+ executable when creating the virtual environment.

---

## 2. Extract the package

Unzip the supplied package. The important layout is:

```text
SentryLab-Complete-Presentation-Package/
├── sentrylab/
│   ├── app.py
│   ├── qa_smoke.py
│   ├── requirements.txt
│   ├── pyproject.toml
│   ├── README.md
│   ├── QA.md
│   ├── TEAMMATE_INSTALL_AND_RUN_GUIDE.md
│   ├── static/
│   └── templates/
├── SentryLab-Incident-Response-Report.md
├── sentrylab-audit-trace.png
└── sentrylab-incident-contained.png
```

Open a terminal and enter the application directory. All commands must be run from inside `sentrylab` because the project uses flat Python imports.

macOS or Linux example:

```bash
cd /path/to/SentryLab-Complete-Presentation-Package/sentrylab
```

Windows PowerShell example:

```powershell
cd C:\path\to\SentryLab-Complete-Presentation-Package\sentrylab
```

Confirm that the terminal is in the correct directory:

```bash
ls
```

Windows PowerShell:

```powershell
dir
```

You should see `app.py`, `qa_smoke.py`, `requirements.txt`, and the `templates` directory.

---

## 3. Create an isolated Python environment

A virtual environment keeps SentryLab dependencies separate from the computer’s global Python installation.

### macOS or Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Windows PowerShell

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

If PowerShell prevents activation, run this once in the current terminal and then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

### Windows Command Prompt

```bat
py -m venv .venv
.venv\Scripts\activate.bat
```

When activation succeeds, the terminal prompt normally begins with `(.venv)`.

Confirm that the active interpreter is correct:

```bash
python --version
python -c "import sys; print(sys.executable)"
```

The displayed executable should be inside the project’s `.venv` directory.

---

## 4. Install the dependency

Upgrade the package installer and install the declared requirements:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Confirm Flask is installed:

```bash
python -c "from importlib.metadata import version; print('Flask', version('flask'))"
```

---

## 5. Run automated QA before the demonstration

Run the test suite before starting the web server:

```bash
python qa_smoke.py
```

The expected final result is:

```text
============================================================
72/72 passed
============================================================
```

The suite uses a temporary database and does not modify the normal demonstration database. It verifies authentication, authorization, all 11 detection rules, incident correlation, evidence integrity, report exports, CSRF protection, redirect safety, security headers, cookie behavior, and logout.

Do not continue with a classroom demonstration if any check fails. Copy the complete failure output and send it to the teammate maintaining the project.

---

## 6. Start SentryLab

Start the application from inside the `sentrylab` directory:

```bash
python app.py
```

Expected terminal output includes:

```text
SentryLab → http://127.0.0.1:5050
admin / Admin#Lab2024   ·   jdoe / Analyst#Lab2024
```

Open this address in a browser:

```text
http://127.0.0.1:5050
```

Keep the terminal open while using the application. Press `Ctrl+C` in that terminal to stop the server.

The Flask warning about a development server is expected. The project is a local lab and must not be exposed directly to the internet.

---

## 7. Lab accounts

| Username | Password | Role |
|---|---|---|
| `admin` | `Admin#Lab2024` | Administrator |
| `jdoe` | `Analyst#Lab2024` | Standard user |

These credentials are intentionally public for the local laboratory. Never reuse them for another system.

---

## 8. Quick functional check

Complete this short check immediately after starting the server:

1. Open the login page.
2. Sign in as `admin`.
3. Confirm that the browser reaches `/dashboard`.
4. Open **Administration → Overview**.
5. Confirm that the page heading is **Administrator overview**.
6. Open **Security operations → Audit log**.
7. Confirm that `auth.login.success`, `session.created`, and `access.granted` records exist.
8. Click **Sign out**.
9. Manually request `http://127.0.0.1:5050/admin`.
10. Confirm that the browser redirects to `/login?next=/admin`.

This proves that login, administrator authorization, audit tracing, logout, and post-logout protection are working.

---

## 9. Recommended classroom demonstration

Use a fresh database for the clearest presentation. See the reset procedure in section 12 before beginning.

### Part A: Show the normal user boundary

1. Sign in as `jdoe`.
2. Point out that the navigation shows only **Dashboard** and **Your sessions**.
3. Manually enter `http://127.0.0.1:5050/admin`.
4. Show the HTTP 403 refusal and the audit entry number.
5. Also request `/admin/users` and `/admin/settings`.
6. Explain that all three requests were refused before administrative data was read.

The first refusal should raise `PRIV-001`. Three different restricted paths within ten minutes should raise critical rule `PRIV-002`.

### Part B: Investigate as the administrator

1. Sign out as `jdoe`.
2. Sign in as `admin`.
3. Open **Security operations → Alerts**.
4. Identify the `PRIV-001` and `PRIV-002` alerts.
5. Open **Security operations → Incidents**.
6. Open the incident linked to `jdoe`.
7. Review severity, summary, findings, cited sequence numbers, timeline, impact, MITRE ATT&CK mappings, and recommendations.
8. Explain that related alerts are grouped by actor into one incident.

### Part C: Demonstrate evidence integrity

1. Open **Security operations → Evidence integrity**.
2. Confirm that the chain is initially marked **Verified**.
3. Record or point out the head digest.
4. Select one audit entry in **Demonstrate tamper detection**.
5. Click **Alter this entry**.
6. Run verification again.
7. Show that verification fails at the exact altered sequence number.
8. Open **Audit log** and show the broken chain marker.

The tamper demonstration deliberately damages the current database’s integrity state. Use it only near the end of a presentation or reset the database afterward.

### Part D: Contain and close the incident

1. Return to the incident.
2. Add analyst notes describing what was checked.
3. Mark the case **contained**.
4. Export the report as Markdown and JSON.
5. Mark the case **closed** after explaining the recovery decision.
6. Sign out and confirm `/admin` is protected again.

---

## 10. Optional attack simulations

The **Security operations → Scenarios** page generates labelled telemetry for five attack patterns. It does not exploit a vulnerability.

Generated records use the source label `simulated`, which remains visible in alerts, incidents, timelines, and report provenance.

Recommended approach:

1. Reset the database.
2. Sign in as `admin`.
3. Run one scenario.
4. Review its alerts and incident.
5. Reset before demonstrating a different scenario if you want separate incidents.

Running several scenarios close together may merge them into one incident because correlation is intentionally actor-based over a 30-minute window.

---

## 11. Configuration options

### Change the listening port

Port 5050 avoids the common macOS AirPlay conflict. If another program already uses it:

macOS or Linux:

```bash
SENTRYLAB_PORT=8080 python app.py
```

Windows PowerShell:

```powershell
$env:SENTRYLAB_PORT = "8080"
python app.py
```

Then open `http://127.0.0.1:8080`.

### Set a stable Flask signing secret

By default, a new signing secret is generated when the process starts. Existing browser-side CSRF sessions therefore become invalid after a restart, which is safe for a local lab.

For a stable secret during a longer exercise:

macOS or Linux:

```bash
SENTRYLAB_SECRET='replace-with-a-long-random-value' python app.py
```

Windows PowerShell:

```powershell
$env:SENTRYLAB_SECRET = "replace-with-a-long-random-value"
python app.py
```

Do not commit a real deployment secret to source control.

### Enable forwarded-address simulation

Forwarded addresses are distrusted by default. Enable them only for the documented local session-anomaly exercise or behind a reverse proxy that you control.

macOS or Linux:

```bash
SENTRYLAB_TRUST_FORWARDED_FOR=1 python app.py
```

Windows PowerShell:

```powershell
$env:SENTRYLAB_TRUST_FORWARDED_FOR = "1"
python app.py
```

Never enable this setting on a directly exposed server. Otherwise clients can forge their apparent source address.

### Force Secure cookies behind HTTPS termination

If HTTPS is terminated by a trusted upstream proxy:

```bash
SENTRYLAB_SECURE_COOKIES=1 python app.py
```

Do not enable Secure cookies while using plain `http://127.0.0.1`, because browsers correctly refuse to send Secure cookies over ordinary HTTP.

---

## 12. Reset the demonstration database

Stop the server with `Ctrl+C` before resetting.

The database is stored at:

```text
instance/sentrylab.db
```

For a recoverable reset, rename the database instead of immediately deleting it.

macOS or Linux:

```bash
mkdir -p backups
mv instance/sentrylab.db "backups/sentrylab-before-reset.db"
python app.py
```

Windows PowerShell:

```powershell
New-Item -ItemType Directory -Force backups
Move-Item instance\sentrylab.db backups\sentrylab-before-reset.db
python app.py
```

The application creates a new database and reseeds the two lab accounts. The backup can be restored later while the server is stopped.

If SQLite `-wal` or `-shm` files are present, move them with the database or wait until the server has closed them before creating the backup.

---

## 13. Troubleshooting

### `ModuleNotFoundError: No module named 'db'`

Cause: the command was run from outside the `sentrylab` directory.

Fix:

```bash
cd /path/to/sentrylab
python app.py
```

### `ModuleNotFoundError: No module named 'flask'`

Cause: dependencies were not installed in the active environment.

Fix:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, use `.\.venv\Scripts\Activate.ps1` instead of the `source` command.

### `TypeError: unsupported operand type(s) for |`

Cause: Python is older than 3.10.

Fix: install Python 3.10 or newer, delete the old `.venv`, and recreate it using the newer interpreter.

### `Address already in use`

Cause: another process owns port 5050.

Fix: start SentryLab with a different port using `SENTRYLAB_PORT`, as shown in section 11.

### Login returns `400 Bad Request`

Cause: the page may have been open across an application restart, so its CSRF token was signed with the previous secret.

Fix: refresh the login page and submit again. If necessary, close the tab and reopen `http://127.0.0.1:5050`.

### Correct password is rejected because the account is locked

Cause: five consecutive failures activate a five-minute lockout.

Fix: wait five minutes or sign in as `admin`, open **Administration → Accounts**, and unlock the affected account.

### The interface has fallback fonts

Cause: Google Fonts could not load because the machine is offline or the network blocks it.

Fix: none is required. The application falls back to system fonts and remains functional.

### The SOC console has no alerts or incidents

Cause: no suspicious activity has occurred in a fresh database.

Fix: perform the standard-user administrator-path demonstration or run a labelled scenario.

### Old alerts remain after restarting

Cause: the SQLite database intentionally persists.

Fix: follow the recoverable reset procedure in section 12.

---

## 14. Safe operating rules

- Run the project only on localhost unless a qualified administrator adds production deployment controls.
- Do not reuse the lab passwords.
- Do not enable forwarded-header trust on an unprotected server.
- Keep the server terminal visible during demonstrations.
- Run QA before presenting.
- Use a disposable or backed-up database before the tamper demonstration.
- Stop the server with `Ctrl+C` when finished.
- Do not treat simulated events as real security evidence; confirm the `source` label.

---

## 15. Final teammate checklist

Before the presentation:

- [ ] Python 3.10+ is installed.
- [ ] The ZIP was fully extracted.
- [ ] The terminal is inside the `sentrylab` directory.
- [ ] The virtual environment is active.
- [ ] Requirements installed successfully.
- [ ] `python qa_smoke.py` reports 72/72.
- [ ] Port 5050 opens in the browser.
- [ ] Admin login reaches the dashboard.
- [ ] `/admin` loads for `admin` and returns 403 for `jdoe`.
- [ ] Audit entries appear in the SOC console.
- [ ] The database is fresh or intentionally retained.
- [ ] A backup exists before demonstrating tampering.
- [ ] The incident-response report and audit screenshot open correctly.

After the presentation:

- [ ] The administrator is signed out.
- [ ] The local server is stopped.
- [ ] Exported reports are saved if required.
- [ ] The demonstration database is archived or reset.

If all items are checked, the teammate is ready to demonstrate SentryLab reliably.
