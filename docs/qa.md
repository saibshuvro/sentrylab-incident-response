# QA and troubleshooting

[Back to SentryLab](../README.md)

## Automated checks

Activate the virtual environment from [Run locally](../README.md#run-locally), enter `sentrylab/`, and run `python qa_smoke.py`. It uses temporary databases and Flask’s test client. It exits with status `0` when all checks pass and `1` when a check fails.

The suite checks the role boundary, all eleven rules, session and browser controls, concurrent audit writes and rollback, same-address report attribution, evidence citations, and source labels in the UI and exports. Its deliberate tamper checks use disposable data.

## Manual checks

| Check | Expected result |
| --- | --- |
| Open `/admin` signed out, then as `jdoe` and `admin` | Signed-out request redirects to sign-in. `jdoe` receives a 403 with the audit entry number. `admin` reaches the page. |
| Run **Administrative surface sweep** once on a fresh database | One critical `jdoe` case shows `PRIV-001` and `PRIV-002`. Its cited evidence is **Simulated**. |
| Follow a `PRIV-002` citation from the case | The corresponding timeline row is highlighted and shows the same sequence number. |
| Open **Evidence integrity** and select **Verify chain now** | The stored chain verifies and the page displays the number of rows in that snapshot. |
| Export both report formats | Both carry the findings, cited sequences, row sources, counts, and integrity verdict. Viewing and exporting can add locally observed context to a subsequent report on a live or mixed case. |
| Save notes, mark contained, and close the case | Notes persist and appear in exports. Closing the case stops new alerts from joining it. |
| Run **Full intrusion chain** on its own fresh database | Findings can group into separate origin and account cases. The default scenario produces one of each. |
| Use a narrow viewport and tab through the main controls | Tables scroll horizontally, focus is visible, and citation links still reach their rows. |

## Reset the demo database

Stop all SentryLab processes before moving the database. From `sentrylab/`, keep a recoverable copy in the ignored `backups` directory. Choose a new backup directory name for each reset.

```sh
mkdir -p ../backups/reset-1
mv instance/sentrylab.db ../backups/reset-1/
python app.py
```

In PowerShell, use `New-Item -ItemType Directory ..\backups\reset-1` and `Move-Item instance\sentrylab.db ..\backups\reset-1\`. If SQLite sidecars remain after shutdown, move them alongside the database with their filenames intact before starting again. To restore a backup, stop the app, archive the active database and any sidecars, and return the saved files to `instance/`.

## Deliberate integrity check

Use a disposable database. Run the demo and verify the chain. In **Evidence integrity → Demonstrate tamper detection**, select a cited row and choose **Alter this entry**. Verification should report that sequence as the first mismatch. The case and both exports should also show the failure. Use the reset procedure to start fresh afterward.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Missing Flask or a dependency | Activate the virtual environment and run `python -m pip install -r requirements.txt` from `sentrylab/`. |
| `No module named db` or `auth` | Run the documented scripts from the `sentrylab/` directory. |
| Port 5050 is busy | Start with `SENTRYLAB_PORT=8080 python app.py`. In PowerShell, set `$env:SENTRYLAB_PORT = '8080'` first. |
| Incidents are empty | Run one scenario from the administrator console. Bootstrapping creates accounts and the schema. |
| Old or combined cases appear | The database persists between runs, and recent alerts sharing a correlation key can join the same case. Use a fresh database to reproduce the README case. |
| Correct password is temporarily refused | Five failed attempts can lock the account. Wait for the lockout or unlock the standard account from **Administration → Accounts**. |
| Login returns 400 | Reload the login form to get a fresh CSRF token. Check for a stable app process and a browser that accepts localhost cookies. |
| The console uses different fonts | The default fonts may be unavailable offline. The app uses system fallbacks. |

The startup command accepts `SENTRYLAB_PORT`, `SENTRYLAB_SECRET` for a stable session-signing key, `SENTRYLAB_TRUST_FORWARDED_FOR` for trusted forwarded addresses, and `SENTRYLAB_SECURE_COOKIES` for HTTPS when TLS terminates upstream. The default localhost walkthrough uses the default settings.
