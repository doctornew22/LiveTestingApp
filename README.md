# LiveTestingApp

A collection of local, intentionally vulnerable practice labs inspired by public reports. These are simulated applications, not the real services they are based on.

> Safety: Run these labs only on a trusted machine. The web servers bind to all interfaces, so do not expose them to the internet or an untrusted network. Keep all test traffic on the local URLs printed by each launcher; never target a third-party service.

## Directory guide

- **IDOR/Momo/** — simulated profile-update IDOR and cross-organization API-key revocation scenarios.
- **IDOR/Taxjar-email-change01/** — simulated account-email takeover and cross-organization accountant-access scenarios.
- **auth/cars-login-baypass/** — simulated Cars login/authentication lab using fictional CrashDesk data.
- In the two IDOR labs, **start.py** launches the main app, mock mailbox, and arena. The auth lab has the same launcher and services. **run.py**, **mailbox_app.py**, and **arena_app.py** are the individual services; **templates/** contains HTML pages and **static/** contains browser assets.

The auth lab upload omits standalone PoC/self-test scripts because they allow a configurable target URL. It also omits generated databases, mailbox/state files, logs, seed-credential notes, and working documents.

Each lab is self-contained and initializes its own generated database and local state the first time it starts.

## Setup

1. Clone the repository and enter it:

~~~sh
git clone https://github.com/doctornew22/LiveTestingApp.git
cd LiveTestingApp
~~~

2. Create and activate a Python virtual environment, then install Flask.

Windows PowerShell:
~~~powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install Flask
~~~

macOS/Linux:
~~~sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install Flask
~~~

## Run a lab

Run a lab from its own directory. Activate the virtual environment in each terminal, keep the launcher running, and use the local URLs it prints. Press Ctrl+C to stop the services.

Momo:
~~~powershell
cd IDOR\Momo
python start.py
~~~

TaxJar email-change:
~~~powershell
cd IDOR\Taxjar-email-change01
python start.py
~~~

Cars login/authentication:
~~~powershell
cd auth\cars-login-baypass
python start.py
~~~

Open the main-app URL printed by the launcher. Use the mailbox URL to view simulated email. Each launcher prints URLs for its own lab; you can run different labs in separate terminals.

## Run the IDOR practice PoCs

Start the matching IDOR lab first, then open a second terminal and use its printed main-app port. Keep the target local.

Momo (replace 51234 with the printed port):
~~~powershell
cd IDOR\Momo
$mainPort = 51234
python scripts\poc_bug1.py $mainPort
python scripts\poc_bug2.py $mainPort
~~~

TaxJar email-change (replace 51234 with the printed main-app port):
~~~powershell
cd IDOR\Taxjar-email-change01
$env:LEDGERLINE_URL = "http://127.0.0.1:51234"
python scripts\poc_bug1.py
python scripts\poc_bug2.py
~~~

For macOS/Linux, set the target with export LEDGERLINE_URL="http://127.0.0.1:51234" before running the TaxJar PoCs. The auth lab PoC/self-test scripts are not included in this repository upload.

## Reset lab data

The PoCs alter lab data. Stop the services before removing only that lab’s generated SQLite database: gatefold.db for Momo, ledgerline.db for TaxJar, or crashdesk.db for the auth lab. Also remove that lab’s .labstate.json and .mailbox.json files if present. The next launch recreates and reseeds the lab.
