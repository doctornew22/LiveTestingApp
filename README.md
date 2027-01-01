# LiveTestingApp

A collection of intentionally vulnerable, simulated applications for local security practice. These are training labs, not the real services they are based on.

## Repository layout

Labs are grouped by topic: each category directory contains separate lab directories, using the pattern category/lab-name. This guide deliberately does not enumerate individual labs, so new labs can be added without editing the root README.

Every lab is launched from its own directory with start.py. To see the available launchers:

Windows PowerShell:
~~~powershell
Get-ChildItem -Recurse -File -Filter start.py | ForEach-Object { $_.DirectoryName }
~~~

macOS/Linux:
~~~sh
find . -type f -name start.py -not -path './.git/*' -exec dirname {} \;
~~~

Each directory containing start.py is an independent lab. Run it using the general steps below. Check the lab directory for a README.md if it has lab-specific notes or optional features.

## Clone the repository

With Git:
~~~sh
git clone https://github.com/doctornew22/LiveTestingApp.git
cd LiveTestingApp
~~~

Without Git, use GitHub’s **Code → Download ZIP**, extract the archive, and open the extracted repository folder.

## Set up Python

Create one virtual environment at the repository root.

Windows PowerShell:
~~~powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
~~~

macOS/Linux:
~~~sh
python3 -m venv .venv
source .venv/bin/activate
~~~

## Select a lab

From the repository root, replace the example value with the directory path printed by the discovery command:
~~~powershell
$labPath = "category\lab-name"
Set-Location $labPath
~~~

Install the lab’s dependencies from its directory. Current Flask labs without a requirements.txt use the fallback shown here.

Windows PowerShell:
~~~powershell
if (Test-Path requirements.txt) {
    python -m pip install -r requirements.txt
} else {
    python -m pip install Flask
}
~~~

macOS/Linux:
~~~sh
if [ -f requirements.txt ]; then
  python -m pip install -r requirements.txt
else
  python -m pip install Flask
fi
~~~

New labs should include requirements.txt so their dependencies are explicit.

## Run a lab

From the selected lab directory:
~~~sh
python start.py
~~~

Open the local URLs printed by the launcher. It may start the main app and supporting services such as a mock mailbox or practice arena. Keep the terminal open; press Ctrl+C to stop the services.

If a lab has a scripts/ directory, use only instructions documented for that lab and keep all target URLs on your own local machine. PoC commands and reset files can differ, so this guide intentionally does not list lab-specific commands or filenames.

## Adding future labs

To keep this root guide stable, add each new lab under a category directory and include:

- start.py as the standard launcher;
- README.md with its purpose, setup, run steps, local-only PoC instructions (if any), and reset guidance;
- requirements.txt listing that lab’s dependencies.

Do not commit generated databases, local state, credentials, caches, or logs.

## Safety

These applications are intentionally vulnerable. Their web servers may bind to all network interfaces; run them only in a trusted environment and do not expose them to the internet or an untrusted network. Never point a practice script at a third-party service.

Generated data is lab-specific. Follow that lab’s reset instructions and remove only its named generated files—not source files.
