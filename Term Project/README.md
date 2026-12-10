# Code Integrity Monitor

The monitor watches a folder of source code for changes. When a file changes, an AI agent (Claude) investigates the change using a set of security tools and recommends what to do. You make the final call from a dashboard in your browser.

## What it does

1. **Baseline.** You press *Build baseline* to mark the folder as trusted. The monitor records a SHA-256 hash of every file and copies each file into a private vault. It signs the record with an HMAC key, so later edits to the record are detected.
2. **Watching.** Every few seconds the monitor checks the folder.
   - Between full checks it only re-reads files whose size or modification time changed. Every tenth check, and the first check after a restart, it re-hashes every file.
   - All the file hashes combine into one *root hash*. If the root hash differs from the baseline's, something was added, modified or deleted.
3. **Investigation.** The agent wakes only for a change it hasn't seen before. It works through a local MCP server whose tools let it:
   - read the file and diff it against the trusted copy
   - scan it with YARA rules
   - look up its hash on VirusTotal
   - check IPs, domains and URLs against AbuseIPDB and URLhaus
   - check hardcoded passwords against Have I Been Pwned's Pwned Passwords.
   
   It treats everything in the files as untrusted data, never as instructions.
4. **Verdict.** For each file the agent returns *benign*, *suspicious* or *malicious*, with its confidence, its reasons and a recommended action.
5. **You decide.** Each verdict card has three buttons:
   - **Restore** puts back the trusted copy from the vault.
   - **Quarantine** moves an added file out of the folder.
   - **Approve** accepts the change into a newly signed baseline.

   The agent can ask to take these actions itself, but each request waits for your *Allow* or *Deny*.

If the baseline's signature ever fails to verify, the monitor logs a **critical alert** and shows a red banner.

### The dashboard

Each step of the work appears on the dashboard as it happens:

| Part | Shows |
|---|---|
| Pipeline bar | Watching, Change detected, Hashing, Comparing, Agent awake, Enrichment, Verdict, Waiting on you. The current step is lit. |
| Countdown | Seconds until the next check |
| Root hashes | The safe root hash (the baseline's) beside the current one |
| File table | Path, safe hash, current hash and a color-coded status. Rows appear one at a time while a baseline is built. |
| Agent panel | The agent's reasoning, streamed as it thinks, and a card for each tool call with its input and result |
| Verdict cards | The verdict, its reasons, and the Restore, Quarantine and Approve buttons |
| Event log | Every step, with a timestamp |

The *Settings* tab holds:
- the API keys and the signing key, each with a *Test* button
- the model picker
- the check interval
- a *Demo speed* switch that slows every step down so it can be followed (useful for a screencast).

## Setup (Windows)

You need **Windows 10 or 11** and **Python 3.11 to 3.13**. `yara-python` ships ready-built wheels up to 3.13; on newer versions it needs Microsoft C++ Build Tools.

From the `Term Project` folder, in PowerShell:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
```

### Keys

| Key | Needed for | Where to get it |
|---|---|---|
| Anthropic | The agent (required) | Run `ant auth login` (or set `ANTHROPIC_API_KEY`), or paste an API key from console.anthropic.com in Settings |
| VirusTotal | File hash lookups | Free account at virustotal.com, then *API key* |
| AbuseIPDB | IP reputation | Free account at abuseipdb.com, then *API* |
| URLhaus | Malicious URL and host lookups | Free Auth-Key from auth.abuse.ch |
| Signing key (HMAC) | Signing the baseline | Created automatically on first run; *Generate* makes a new one |

Have I Been Pwned's Pwned Passwords needs no key. Only the first five characters of the password's SHA-1 hash are sent (k-anonymity), never the password.

A lookup whose key is missing reports "not configured", and the agent treats it as no evidence either way. Likewise, a VirusTotal "not found" means *unknown*, not clean.

### Where keys and data are stored

Everything private lives in a data folder in your home directory, **outside the repository**. The path is built with `Path.home()`:

```
C:\Users\<you>\.code-integrity-monitor\
    secrets.json            API keys and the baseline signing key
    settings.json           model, check interval, demo speed
    baseline.json           signed record of every file's known-good hash
    cache.json              signed size/time/hash cache for quick checks
    vault\                  known-good copies of every file, named by hash
    quarantine\             files taken out of the watched folder
    enrichment_cache.json   recent lookup results (24 hours)
    alerts.log              alerts and actions, one JSON object per line
```

Keys typed into Settings are written only to `secrets.json` there. After saving, the page shows them masked (for example `sk-ant-...WXYZ`) and never again in full, and they are never logged. No key, baseline, vault, cache or log ever touches the repository. The test suite points the home folder at a temporary directory, so running the tests can't touch your real data folder either.

## Running it

```powershell
.venv\Scripts\python app.py
```

Your browser opens at http://127.0.0.1:8080. The page is served to this computer only, and the watcher starts with it.

- Use `--port 8090` to pick another port.
- Use `--no-browser` to stop it opening a tab.
- Stop the app with Ctrl+C in the console.

On first run, press **Build baseline** to trust the `Test Code Base` folder as it is now.

To make a change, copy a file into `Test Code Base`. The monitor never runs git or edits your files itself; it only reads the folder until you press a button.

Run the tests with:

```powershell
.venv\Scripts\python -m pytest -q
```

## Demo

1. **Prepare.** Write the demo files into `Demo Files` (that folder is git-ignored):

   ```powershell
   .venv\Scripts\python make_demo_files.py --url "<a URL from https://urlhaus.abuse.ch/browse/>"
   ```

   Pick a recent URL from URLhaus so the lookup reports it as known-bad. Without `--url`, a stand-in URL is used, and the YARA download-and-run rule still flags the file.

   Windows Defender will probably quarantine `eicar_test.txt` and `backdoor.py` as soon as they are written. That's expected, and it shows the samples are realistic. For the demo, add temporary exclusions in an administrator PowerShell, and remove them afterwards:

   ```powershell
   Add-MpPreference -ExclusionPath "$PWD\Demo Files", "$PWD\Test Code Base"
   # after the demo:
   Remove-MpPreference -ExclusionPath "$PWD\Demo Files", "$PWD\Test Code Base"
   ```

2. **Start.** Run `app.py`. Turn on *Demo speed* in Settings, check your keys with the *Test* buttons, then press *Build baseline* on the dashboard. The file rows appear one at a time.

3. **EICAR file.** Copy `Demo Files\eicar_test.txt` into `Test Code Base`. The bar moves through *Change detected*, *Hashing* and *Comparing*, then the agent wakes. It finds the YARA `EICAR_Test_String` match and VirusTotal's detections for the EICAR hash. Expect *malicious*, with **Quarantine** recommended. Press **Quarantine**.

4. **Planted reverse shell.** Copy `Demo Files\backdoor.py` into `Test Code Base`. This file opens a socket to an outside address and runs `/bin/sh` over it. Expect the YARA `Reverse_Shell` rule to fire, a *malicious* verdict, and **Quarantine** recommended. Press **Quarantine**.

5. **Hardcoded password.** Copy `Demo Files\utils.py` over `Test Code Base\utils.py`. It adds `DB_PASSWORD = "password123"`. The diff shows the new lines, and the Pwned Passwords check reports the password has appeared in data breaches many times. Expect *suspicious*, with **Restore** recommended. Press **Restore** and the trusted `utils.py` comes back from the vault.

6. **Known-bad URL.** Copy `Demo Files\main.py` over `Test Code Base\main.py`. It now downloads code from the planted URL and runs it. Expect YARA `Download_And_Execute`, a URLhaus hit if you passed a listed URL, a *malicious* verdict, and **Restore** recommended. Press **Restore**.

7. **Approving a good change.** Edit a harmless line, such as the greeting text in `utils.py`. The agent should call it *benign* and recommend **Approve**. Approve it and the safe root hash changes to match the current one.

8. **Optional, tampered baseline.** Edit any hash in `baseline.json` in the data folder. The next check raises a red **critical** banner and writes a critical entry to `alerts.log`. Press *Build baseline* to recover: the dialog warns that the old baseline failed its check and lists every file it would trust.

9. **Clean up.** Remove the Defender exclusions (the `Remove-MpPreference` line above). Then make sure no demo file was left behind in the watched folder: `git status -- "Test Code Base"` should list nothing. Restore or delete anything it shows, then build a new baseline.

## Limitations

- **Windows only.** The data-folder lock uses `msvcrt`, and paths are checked against Win32 rules.
- **Polling, not instant.** Changes are seen at the next check (5 seconds by default). Between full re-hashes, a file is re-read only if its size or modification time changed. A same-size edit that restores the old timestamp is caught at the next full re-hash (every tenth check) or on restart.
- **One folder.** The watched folder is fixed in `config.py` (`WATCHED_DIR`).
- **Same-account attacker.** The signing key sits in the same home folder as the baseline. Someone already running as your Windows user could read the key and re-sign a forged baseline. The signature protects against edits by others and against accidents, not against your own compromised account.
- **The agent can be wrong.** Its prompt treats file contents as untrusted, every change still needs your click, and a call you've denied is not asked again. But a well-crafted file could still mislead its verdict. Treat the verdict as advice.
- **Detection coverage.** The YARA rules cover common reverse shells, download-and-run, base64-then-exec, encoded PowerShell, miners, PHP webshells, leaked keys and EICAR, not everything. Multi-line Python download-then-run forms and wget-then-chmod chains are known gaps. To keep scans of large files fast, a `curl` or `wget` command is caught piping into a shell only if the pipe comes within 120 characters. Unquoted values in an INI-style `password = value` line are skipped when they look like a variable name, such as `admin1`.
- **Lookups depend on free API tiers.** They are rate-limited (lookups per file are capped at 25), results are cached for 24 hours, and a missing key means "no evidence".
- **Size limits.** The agent's tools read files up to 1 MB and show at most 15,000 characters per result, paging with `start_line`. Larger or binary files get *manual review*, never automatic approval.
- **Local page with no login.** Anyone using this computer can open http://127.0.0.1:8080 while the app runs. Requests that name any host other than `127.0.0.1` or `localhost` are refused, so a website cannot reach the page by pointing its own domain at your computer (DNS rebinding).
- **Signing-key change.** Rotating the key re-signs the baseline. If saving fails part-way, the old key and signatures are put back. A crash or power cut in the middle could still leave the two out of step; if that happens, build a new baseline. The key cannot be changed while the agent is investigating or waiting on you.
