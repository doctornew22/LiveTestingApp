# LiveTestingApp

A set of intentionally vulnerable apps for practicing security testing locally. These are just mock setups for learning, not the real services.

## Folder Structure

Labs are sorted by topic like this: `category/lab-name`.

Each lab runs from its own folder using `start.py`. To list all available labs:

**Windows (PowerShell):**
```powershell
Get-ChildItem -Recurse -File -Filter start.py | ForEach-Object { $_.DirectoryName }
```

**macOS / Linux:**
```sh
find . -type f -name start.py -not -path './.git/*' -exec dirname {} \;
```

Every folder that has a `start.py` works on its own. If a lab has a `README.md` inside, check it for any extra notes or features.

## Getting the Code

Clone it with Git:
```sh
git clone [https://github.com/doctornew22/LiveTestingApp.git](https://github.com/doctornew22/LiveTestingApp.git)
cd LiveTestingApp
```

Or just click **Code -> Download ZIP** on GitHub, unzip it, and open the folder.

## Python Setup

Set up one virtual environment in the root folder so you don't have to make one for every lab.

**Windows (PowerShell):**
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**
```sh
python3 -m venv .venv
source .venv/bin/activate
```

## Picking a Lab & Installing Packages

Go into the lab folder you want to run (replace `category/lab-name` with the path you found earlier):

**Windows (PowerShell):**
```powershell
Set-Location "category\lab-name"
```

**macOS / Linux:**
```sh
cd category/lab-name
```

Then install what it needs. If a Flask lab doesn't have a `requirements.txt` yet, these commands will just install Flask.

**Windows (PowerShell):**
```powershell
if (Test-Path requirements.txt) {
    python -m pip install -r requirements.txt
} else {
    python -m pip install Flask
}
```

**macOS / Linux:**
```sh
if [ -f requirements.txt ]; then
  python -m pip install -r requirements.txt
else
  python -m pip install Flask
fi
```

## Running a Lab

Inside the lab folder, run:
```sh
python start.py
```

The terminal will print the local URLs—just open them in your browser. Some labs also spin up helper services (like a fake mailbox) alongside the main app. Leave the terminal running while you work, and hit `Ctrl+C` when you're done.

If a lab has a `scripts/` folder, stick to whatever is in that lab's own README and keep everything pointed at localhost. PoC commands and reset files are different for each lab, so I didn't list them here.

## Adding New Labs

If you add a new lab under a category folder, include these three files:
- `start.py` to launch it
- `requirements.txt` for its dependencies
- `README.md` explaining what it is, how to run it, any local PoC steps, and how to reset it

Please don't commit generated databases, logs, caches, local state files, or credentials.

## Warning

These apps are vulnerable on purpose, and some of them might listen on all network interfaces. Only run them on your own machine or a trusted local network—never put them online or point any test scripts at real websites.

To reset a lab, follow its own README and only delete the generated files it mentions (not the source code).
