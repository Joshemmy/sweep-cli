# Sweep

A safe, reversible Windows command-line file organiser built purely with the Python 3.11+ standard library.

Sweep tidies loose top-level files in your user folders without deleting or overwriting anything. Every run previews the exact move plan first (dry-run by default), records every intent in a write-ahead undo log before moving files, and reverses any run with a single command.

## Key Principles

* **Dry-run by default:** CLI runs are strictly read-only unless `--apply` is passed explicitly.
* **Write-ahead undo log:** Each planned move is recorded atomically as `pending` in `%USERPROFILE%\.sweep\logs\<run_id>.json` before `shutil.move` runs, then updated to `committed`, `skipped`, or `failed` for reliable crash recovery.
* **Zero deletions or overwrites:** Sweep never deletes files or folders. Existing destination filenames trigger Windows-style numbering (`report (1).pdf`, `report (2).pdf`).
* **Zero third-party dependencies:** Runs using Python's built-in modules only.

## Requirements

* Windows 10 or Windows 11
* Python 3.11 or newer (zero third-party runtime dependencies)

## Installation (Optional Global Launcher)

You can run `python sweep.py` directly from the repository, or install the `sweep` command globally into your Python environment in editable mode:

```powershell
pip install -e .
```

Once installed, `sweep` works from any folder in Command Prompt or PowerShell while continuing to load `rules.json` from the repository directory.

## Quick Start

Run `sweep` from any folder (or `python sweep.py` from the repository root):

```powershell
# Launch the interactive menu (when run with no arguments in a terminal)
sweep

# Preview planned moves without modifying disk (dry-run)
sweep --target "%USERPROFILE%\Downloads"

# Apply planned moves across default targets (Downloads, Desktop, Documents)
sweep --apply

# Preview or apply with opt-in kebab-case filename normalisation
sweep --kebab --target "%USERPROFILE%\Downloads"
sweep --kebab --apply

# Target specific folders (repeatable) and optionally override rules or log paths
sweep --target "%USERPROFILE%\Downloads" --target "%USERPROFILE%\Desktop" --rules rules.json --log-dir "%USERPROFILE%\.sweep\logs" --apply

# Undo the most recent run, or reverse a specific run ID
sweep undo
sweep undo --run 20260101T120000Z_ab12cd34
```

### Interactive Mode

Running `sweep` (or `python sweep.py`) with no arguments in an interactive terminal runs an immediate read-only scan and displays a compact dashboard (target folders, scan summary, top extensions, any smart file groups spotted, and the active naming mode, which defaults to `Original names (kebab-case: OFF)`), followed by a 5-option menu:

1. Guided sort (review groups, preview plan, then apply)
2. Switch folder (`Downloads`, `Desktop`, `Documents`, all defaults, or a custom path)
3. Toggle kebab-case naming (currently OFF/ON; opt-in, defaults to OFF)
4. Undo a previous run
5. Exit

Redirected or piped output (`sweep > plan.txt`) automatically bypasses interactive mode and prints the read-only dry-run table.

### CLI Options

| Command / Flag | Description | Default |
|---|---|---|
| `--apply` | Execute planned moves | Dry-run only |
| `--kebab` | Normalise destination filenames to lowercase kebab-case | Off (preserve original names) |
| `--target <path>` | Target folder to scan (repeatable) | `Downloads`, `Desktop`, `Documents` |
| `--rules <path>` | Path to `rules.json` | `rules.json` alongside `sweep.py` |
| `--log-dir <path>` | Directory for write-ahead undo logs | `%USERPROFILE%\.sweep\logs` |
| `undo` | Reverse the latest non-undone run | Latest active log |
| `undo --run <id>` | Reverse a specific logged run ID | Latest active log |

## Smart Sorting

Sweep evaluates eligible loose files in three ordered stages:

1. **Title rules (`title_rules`):** Keywords in `rules.json` are matched first against filename stems using word-boundary patterns, routing matching files into named buckets (such as `Receipts`, `Presentations`, `Transcripts`, or `Diagrams`) before extension checks run.
2. **Auto-discovered file groups (in Guided sort, option `1`):** Inspects only eligible `planned` filenames (never skipped files or file contents), strips noise words (stopwords, media tags, versions, months, short titles, and standalone numbers), and surfaces non-overlapping 1- or 2-token groups of 3 or more files within the same target folder. Approved groups apply to the current run and can optionally be saved to `rules.json`.
3. **Extension rules (`rules`):** Remaining files are sorted in order into `Documents`, `Images`, `Video`, `Audio`, `Archives`, `Installers`, or `Other` (`*`).

## Built-in Safety Guards

* **Top-level loose files only:** Never recurses into subdirectories and never moves folders or symbolic links.
* **Protected system paths:** Blocks `C:\Windows`, `Program Files`, `Program Files (x86)`, and `AppData` (subdirectories under `%TEMP%` are permitted only when explicitly targeted for sandboxing).
* **Excluded file types:** Always skips `.lnk`, `.url`, `.ini`, `.rdp`, `.key`, and `.pem` files.
* **Partial downloads:** Skips `.crdownload`, `.part`, `.tmp`, and `.opdownload` files.
* **Temporary Office files:** Skips lock/temp files whose names begin with `~$`.
* **24-hour safety buffer:** Skips files modified within the last 24 hours.
* **Locked files:** Checks sharing access via `CreateFileW` and skips files open in another process.
* **OneDrive cloud placeholders:** Checks `FILE_ATTRIBUTE_OFFLINE` and `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` via `GetFileAttributesW` before opening handles, avoiding unwanted cloud hydration.
* **Project-safe mode:** Skips loose files in any target folder that directly contains `.git`, `pyproject.toml`, `package.json`, `.blend`, `.aep`, or `.prproj`.
* **Safe folder names:** Rejects Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`), illegal NTFS characters, and leading or trailing dots/spaces, while tracking destination collisions case-insensitively.

## Customising `rules.json`

Edit [rules.json](rules.json) to adjust sorting without changing Python code:

* `title_rules`: Ordered list of `{"bucket": "<FolderName>", "keywords": ["..."]}` entries evaluated first against filename stems (multi-word keywords match across spaces, hyphens, and underscores).
* `rules`: Ordered list of `{"category": "<FolderName>", "extensions": [".ext", ...]}` entries evaluated when no title rule matches, ending with `"*"` as a catch-all.

## Running the Test Suite

All automated tests run inside isolated temporary directories and never touch your real user folders:

```powershell
python -m unittest discover -s tests -v
```

## Project Layout

```text
file-ish/
├── AGENTS.md
├── PROJECT.md
├── README.md
├── clustering.py
├── pyproject.toml
├── rules.json
├── sweep.py
└── tests/
    └── test_sweep.py
```
