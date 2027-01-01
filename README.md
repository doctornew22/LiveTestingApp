# LiveTestingApp


A collection of **local, intentionally vulnerable IDOR practice labs** inspired by public reports. These are simulated applications, not the real services they are based on.


> **Safety:** Run these labs only on a trusted machine for practice. The web servers bind to all interfaces, so do not expose them to the internet or an untrusted network. Keep the PoC target URLs set to the local URLs printed by the launcher; never aim them at a third-party service.


## Directory guide


- **`IDOR/Momo/`** — simulated profile-update IDOR and cross-organization API-key revocation scenarios.
- **`IDOR/Taxjar-email-change01/`** — simulated account-email takeover and cross-organization accountant-access scenarios.
- In each lab, **`start.py`** launches the main app, mock mailbox, and arena; **`run.py`**, **`mailbox_app.py`**, and **`arena_app.py`** are the individual services. **`scripts/`** contains local practice PoCs, **`templates/`** contains HTML pages, and **`static/`** contains browser assets.


Each lab is self-contained and has its own generated database and local state. Database files are not tracked; the app initializes and seeds them the first time it starts.


## Setup


1. Clone the repository and enter it:


   ```sh
   git clone https://github.com/doctornew22/LiveTestingApp.git
   cd LiveTestingApp
   ```


2. Create and activate a Python virtual environment, then install Flask.


   **Windows PowerShell:**
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install Flask
   ```


   **macOS/Linux:**
   ```sh
   python3 -m venv .venv
   source .venv/bin/activate
   python -m pip install Flask
   ```


## Run a lab


Run a lab from its own directory. In each terminal, activate the virtual environment first. Keep the terminal open; the launcher prints local URLs and dynamically selected ports for each service. Press **Ctrl+C** to stop that lab.


**Momo:**
```powershell
cd IDOR\Momo
python start.py
```


**TaxJar email-change:**
```powershell
cd IDOR\Taxjar-email-change01
python start.py
```


Open the main-app URL printed by the launcher. Use the mailbox URL to view simulated email, such as password-reset messages. You can run both labs in separate terminals; use each launcher’s URLs with its matching lab.


## Run the practice PoCs


Start the matching lab first, then open a second terminal and use the **main-app port** printed by that lab’s launcher.


**Momo** (replace `51234` with the printed port):
```powershell
cd IDOR\Momo
$mainPort = 51234
python scripts\poc_bug1.py $mainPort
python scripts\poc_bug2.py $mainPort
```


**TaxJar email-change** (replace `51234` with the printed main-app port):
```powershell
cd IDOR\Taxjar-email-change01
$env:LEDGERLINE_URL = "http://127.0.0.1:51234"
python scripts\poc_bug1.py
python scripts\poc_bug2.py
```


For macOS/Linux, set the target in that terminal with `export LEDGERLINE_URL="http://127.0.0.1:51234"` before running the TaxJar PoCs. Keep it pointed at `127.0.0.1`.


The PoCs alter lab data. To reset a lab, stop its services and remove only that lab’s generated SQLite database (`gatefold.db` for Momo or `ledgerline.db` for TaxJar) and its `.labstate.json` and `.mailbox.json` files. The next launch recreates and reseeds the lab.
