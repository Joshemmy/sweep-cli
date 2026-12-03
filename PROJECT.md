# PROJECT.md: Sweep (v1)

## Overview
Sweep is a lightweight Python 3.11+ CLI tool for Windows that organises loose files in `Downloads`, `Desktop`, and `Documents` using user-editable rules. Its core advantage is trust: every run previews the exact move plan first, logs every action before execution using a write-ahead log, and reverses any run with a single command.

## Target Scope (v1)
* **Audience:** Personal utility and technical portfolio project for Windows users comfortable with the command line.
* **Target folders:** `%USERPROFILE%\Downloads`, `%USERPROFILE%\Desktop`, and `%USERPROFILE%\Documents` (top-level loose files only).
* **Categories (via `rules.json`):** `Documents`, `Images`, `Video`, `Audio`, `Archives`, `Installers`, and `Other`.

## Core Features
1. **Rule-based sorting:** Extensions map to destination subfolders defined in a plain, editable `rules.json` file. Rules are evaluated in order.
2. **Dry-run by default (`sweep`):** Scans target folders, resolves collisions in memory, and prints a formatted table of planned moves (`Source`, `Destination`, `Rule`, `Status`) plus a per-category summary count. Makes zero disk changes.
3. **Explicit execution (`sweep --apply`):** Moves approved files, skips unsafe or locked files with clear reasons, and prints a final execution summary.
4. **Write-ahead undo log (`sweep undo` and `sweep undo --run <id>`):** Writes timestamped JSON logs to `%USERPROFILE%\.sweep\logs\`. Logs each move intent before moving and updates status after, ensuring `undo` works even after a mid-run crash.
5. **Collision handling:** Automatically appends `(1)`, `(2)`, etc. to incoming filenames when a target file already exists.

## Hard Constraints
* **Zero third-party packages:** Python 3.11+ standard library only.
* **Zero destructive actions:** No file deletion, no overwriting, no moving of folders.
* **Strict safety guards:** Hard exclusions for system directories, `.lnk`/`.url`/`.ini` files, partial downloads (`.crdownload`, `.part`, `.tmp`), files modified in the last 24 hours, locked files, and OneDrive cloud-only placeholders.
* **No unattended moves:** Manual `--apply` only in v1; no Task Scheduler auto-apply.
* **Strictly British English:** All user-facing text, logs, and docs use British English with no em dashes.

## Explicitly Out of Scope for v1
* Whole-drive reorganisation or recursive folder sorting
* Deleting duplicates or hash-based deduplication
* Content-based renaming or AI classification
* GUI, system tray icon, or code-signed `.exe` installer
* Cloud sync management or automatic weekly scheduling

## Proposed Directory Layout
```text
sweep/
├── AGENTS.md
├── PROJECT.md
├── README.md
├── rules.json
├── sweep.py
└── tests/
    └── test_sweep.py