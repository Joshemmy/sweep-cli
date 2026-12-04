# Sweep

A safe, reversible Windows command-line file organiser built purely with the Python 3.11+ standard library.

<!-- ![Sweep demo](https://raw.githubusercontent.com/Joshemmy/sweep-cli/main/assets/demo.gif) -->

Sweep tidies loose top-level files in your user folders without deleting or overwriting anything. Every run previews the exact move plan first (dry-run by default), records every intent in a write-ahead undo log before moving files, and reverses any run with a single command.

## Key Principles

* **Dry-run by default:** CLI runs are strictly read-only unless `--apply` is passed explicitly.
* **Write-ahead undo log:** Each planned move is recorded atomically as `pending` in `%USERPROFILE%\.sweep\logs\<run_id>.json` before `shutil.move` runs, then updated to `committed`, `skipped`, or `failed` for reliable crash recovery.
* **Zero deletions or overwrites:** Sweep never deletes files or folders. Existing destination filenames trigger Windows-style numbering (`report (1).pdf`, `report (2).pdf`).
* **Zero third-party dependencies:** Runs using Python's built-in modules only.

## Requirements

* Windows 10 or Windows 11
* Python 3.11 or newer (only required for `pip` or source runs; the standalone `sweep.exe` needs no Python installation)

## Installation

### Option A: With Python 3.11+ (`pip`)

Install the `sweep` command globally from PyPI:

```powershell
pip install filesweep-cli
```

To upgrade an existing installation:

```powershell
pip install --upgrade filesweep-cli
```

From a local clone, you can also run `python -m filesweep.sweep` directly or install in editable mode with `pip install -e .` (which loads `filesweep/rules.json` from the package directory).

### Option B: No Python Required (Standalone Windows EXE)

Download `sweep.exe` directly from the [GitHub Releases page](https://github.com/Joshemmy/sweep-cli/releases/latest), then double-click `sweep.exe` to launch the interactive menu or run it from PowerShell:

```powershell
# Launch interactive mode
.\sweep.exe

# Preview planned moves without modifying disk (dry-run)
.\sweep.exe --target "%USERPROFILE%\Downloads"
```

> **SmartScreen notice:** Because `sweep.exe` is currently unsigned, Windows Defender SmartScreen may display a warning prompt on first launch. Click **More info**, then click **Run anyway** to proceed.

## Quick Start

Run `sweep` from any folder (or `python -m filesweep.sweep` from the repository root):

```powershell
# Launch the interactive menu (when run with no arguments in a terminal)
sweep

# Preview planned moves without modifying disk (dry-run)
sweep --target "%USERPROFILE%\Downloads"
sweep --target "%USERPROFILE%\Downloads" --show-skipped

# Apply planned moves across default targets (Downloads, Desktop, Documents)
sweep --apply

# Preview or apply with opt-in kebab-case filename and folder normalisation
sweep --kebab --target "%USERPROFILE%\Downloads"
sweep --kebab --apply

# Preview or apply in-place kebab-case renaming without moving into category folders
sweep --rename-only --target "%USERPROFILE%\Downloads" --target "%USERPROFILE%\Desktop"
sweep --rename-only --rename-folders --target "%USERPROFILE%\Projects" --apply

# Target specific folders (repeatable) and optionally override rules or log paths
sweep --target "%USERPROFILE%\Downloads" --target "%USERPROFILE%\Desktop" --rules rules.json --log-dir "%USERPROFILE%\.sweep\logs" --apply

# List recent runs, preview a rollback, undo the most recent run, or reverse a specific run ID
sweep undo --list
sweep undo --dry-run
sweep undo
sweep undo --run 20260101T120000Z_ab12cd34

# Show the installed Sweep version
sweep --version
```

### Interactive Mode

Running `sweep` (or `python -m filesweep.sweep`) with no arguments in an interactive terminal runs an immediate read-only scan and displays a compact dashboard (target folders, scan summary, top extensions, any smart file groups spotted, and the active naming mode, which defaults to `Original names (kebab-case: OFF)`), followed by a 6-option menu:

1. Guided sort (review groups, preview plan, then apply)
2. Switch folder (`Downloads`, `Desktop`, `Documents`, all defaults, or a custom path)
3. Toggle kebab-case naming (currently OFF/ON; opt-in, defaults to OFF)
4. Undo a previous run (list the 10 most recent runs with status, relative time, action summary, and target folder, preview up to 5 items to restore, then confirm)
5. Batch rename files or folders (kebab-case) (pick one or more folders, choose files only, subfolders only, or folders and files inside them, preview plan, then confirm)
6. Exit

Redirected or piped output (`sweep > plan.txt`) automatically bypasses interactive mode and prints the read-only dry-run preview.

Dry-run and apply reports separate actionable items (`PLANNED CHANGES` or `APPLIED CHANGES`) from a grouped `SKIPPED` reason summary, keeping category totals at the bottom. Pass `--show-skipped` on the CLI, or type `s` at the interactive apply confirmation prompt, to inspect a separate `SKIPPED ITEMS` table listing every skipped path and reason.

### CLI Options

| Command / Flag | Description | Default |
|---|---|---|
| `--version` | Show the Sweep version and exit | - |
| `--apply` | Execute planned moves or renames | Dry-run only |
| `--show-skipped` | Print a separate `SKIPPED ITEMS` table listing every skipped path and reason | Off (grouped summary only) |
| `--kebab` | Normalise destination filenames and auto-created category/cluster folders to lowercase kebab-case when sorting | Off (preserve original names and Title Case folders) |
| `--rename-only` | Rename eligible loose files in place to lowercase kebab-case without moving into category folders | Off (sort into folders) |
| `--rename-folders` | Opt-in: rename safe top-level subfolders (and eligible files inside them when combined with `--rename-only`) to lowercase kebab-case | Off (never rename folders) |
| `--target <path>` | Target folder to scan (repeatable) | `Downloads`, `Desktop`, `Documents` |
| `--rules <path>` | Path to `rules.json` | Bundled `filesweep/rules.json` |
| `--log-dir <path>` | Directory for write-ahead undo logs | `%USERPROFILE%\.sweep\logs` |
| `undo` | Reverse the latest non-undone run | Latest active log |
| `undo --run <id>` | Reverse a specific logged run ID | Latest active log |
| `undo --list` | Display up to 10 recent logged runs with status, timestamp, action summary, and target folder | - |
| `undo --dry-run` | Preview items that would be restored for the selected run without modifying disk | - |

## Smart Sorting

Sweep evaluates eligible loose files in four ordered stages:

1. **Title rules (`title_rules`):** Keywords in `rules.json` are matched first against filename stems using word-boundary patterns, routing matching files into named buckets (such as `Receipts`, `Presentations`, `Transcripts`, or `Diagrams`) before other checks run.
2. **Existing-folder matching:** Scans safe top-level subfolders in the target folder (ignoring hidden/dot folders, system folders, generic fallback categories from `rules.json`, project-marker folders, and short or vague names such as `new`, `work`, `misc`, `temp`, `files`, `folder`, `stuff`, `final`). A loose file matches an existing folder only when all meaningful tokens of that folder appear in the filename stem, picking the unique most-specific match (leaving ties unmatched) while preserving the existing folder's exact on-disk name.
3. **Auto-discovered file groups (in Guided sort, option `1`):** Inspects remaining eligible `planned` filenames (never skipped files, title-rule matches, existing-folder matches, or file contents), strips noise words (stopwords, media tags, versions, months, short titles, and standalone numbers), and surfaces non-overlapping 1- or 2-token groups of 3 or more files within the same target folder. Approved groups apply to the current run and can optionally be saved to `rules.json`.
4. **Extension rules (`rules`):** Remaining files are sorted in order into `Documents`, `Images`, `Video`, `Audio`, `Archives`, `Installers`, or `Other` (`*`).

## Built-in Safety Guards

* **Top-level loose files by default:** Scans only the top level of target folders. Folder renaming is strictly opt-in (`--rename-folders` or interactive option `5`). When combined with `--rename-only` (or interactive scope `c`), Sweep also renames eligible files directly inside safe top-level subfolders (applying inner-file renames before parent-folder renames so WAL undo reverses them cleanly) without recursing deeper or following symbolic links.
* **Protected system paths:** Blocks `C:\Windows`, `Program Files`, `Program Files (x86)`, and `AppData` (subdirectories under `%TEMP%` are permitted only when explicitly targeted for sandboxing).
* **Excluded file types:** Always skips `.lnk`, `.url`, `.ini`, `.rdp`, `.key`, and `.pem` files.
* **Partial downloads:** Skips `.crdownload`, `.part`, `.tmp`, and `.opdownload` files.
* **Temporary Office files:** Skips lock/temp files whose names begin with `~$`.
* **24-hour safety buffer:** Skips files modified within the last 24 hours.
* **Locked files and folders:** Checks sharing access via `CreateFileW` and skips locked items (as well as folders or rename-mode files that raise `PermissionError` during rename) without crashing.
* **OneDrive cloud placeholders:** Checks `FILE_ATTRIBUTE_OFFLINE` and `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` via `GetFileAttributesW` before opening handles, avoiding unwanted cloud hydration.
* **Project-safe mode and folder guards:** Skips loose files in any target folder that directly contains `.git`, `pyproject.toml`, `package.json`, `.blend`, `.aep`, or `.prproj`. In `--rename-folders` mode, also skips hidden/dot folders (starting with `.`), cloud-sync root folders (`OneDrive`, `OneDrive - ...`, `Dropbox`, `Google Drive`, `iCloudDrive`), and subfolders containing `.git`, `package.json`, `pyproject.toml`, `requirements.txt`, `.venv`, or `venv`.
* **Safe folder names and collision numbering:** Rejects Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`), illegal NTFS characters, and leading or trailing dots/spaces. Keeps original names untouched if kebab-case normalisation yields an empty string or reserved name, and resolves collisions using Windows-style numbering (`(1)`, `(2)`).

## Customising `rules.json`

Edit [filesweep/rules.json](filesweep/rules.json) to adjust sorting without changing Python code:

* `title_rules`: Ordered list of `{"bucket": "<FolderName>", "keywords": ["..."]}` entries evaluated first against filename stems (multi-word keywords match across spaces, hyphens, and underscores).
* `rules`: Ordered list of `{"category": "<FolderName>", "extensions": [".ext", ...]}` entries evaluated when no title rule matches, ending with `"*"` as a catch-all.

## Running the Test Suite

All automated tests run inside isolated temporary directories and never touch your real user folders:

```powershell
python -m unittest discover -s tests -v
```

## Project Layout

```text
filesweep-cli/
├── LICENSE
├── README.md
├── filesweep/
│   ├── __init__.py
│   ├── clustering.py
│   ├── rules.json
│   └── sweep.py
├── pyproject.toml
└── tests/
    └── test_sweep.py
```
