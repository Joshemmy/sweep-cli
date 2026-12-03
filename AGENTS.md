# AGENTS.md

## Role and Operating Standard
You are building **Sweep**, a Windows command-line file organiser written in Python 3.11+. Prioritise file safety, deterministic behaviour, and clean reversibility over feature count.

## Hard Constraints
1. **Standard library only:** Use only Python 3.11+ built-in modules (`pathlib`, `shutil`, `json`, `argparse`, `logging`, `ctypes`, `datetime`, `uuid`, `os`, `sys`). Do not add third-party dependencies.
2. **Never delete files:** Sweep may only move loose files. Never call `unlink()`, `rmdir()`, `shutil.rmtree()`, or send files to the Recycle Bin.
3. **Never overwrite files:** If a destination filename exists, rename the incoming file using Windows-style numbering (`report (1).pdf`, `report (2).pdf`).
4. **Top-level loose files only:** Scan only the top level of configured target folders (`Downloads`, `Desktop`, `Documents`). Never recurse into subdirectories and never move directories.
5. **Dry-run by default:** Running `sweep` without flags must be strictly read-only. Disk changes are allowed only when `--apply` is passed explicitly.
6. **Write-ahead undo logging:** Record every planned move to `%USERPROFILE%\.sweep\logs\<run_id>.json` with status `pending` *before* calling `shutil.move`, then update the entry to `committed`, `skipped`, or `failed` immediately after.
7. **Mandatory safety exclusions:** Always skip:
   * System paths (`C:\Windows`, `Program Files`, `Program Files (x86)`, `AppData`)
   * Desktop and folder shortcuts (`.lnk`, `.url`, `.ini`)
   * Partial browser downloads (`.crdownload`, `.part`, `.tmp`, `.opdownload`)
   * Files modified within the last 24 hours
   * Files currently locked by another process
   * OneDrive cloud-only placeholder files (check Windows attributes `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` `0x00400000` and `FILE_ATTRIBUTE_OFFLINE` `0x00001000` via `ctypes`)
   * Any target folder that directly contains a `.git` directory or active project markers (`.blend`, `.aep`, `.prproj`, `pyproject.toml`, `package.json`) if project-safe mode is triggered for sibling assets
8. **No silent background automation in v1:** Do not build Task Scheduler scripts, background daemons, or automatic `--apply` triggers.
9. **Code style and language:** Use British English in all comments, docstrings, CLI output, and documentation. Do not use em dashes anywhere. Keep total core implementation concise and readable (target 250 to 350 lines across modular files).

## Verification Rules
* Never test `--apply` or `undo` against real user folders during development.
* Build and run an automated `unittest` suite inside a temporary sandbox directory covering: dry-run immutability, rule ordering, collision renaming, 24-hour exclusion, `.lnk` and partial download exclusion, locked-file skipping, and full `undo` restoration (including simulated mid-run crash recovery).
* Report any failing test or unhandled Windows edge case plainly before claiming completion.

## Git Rules
* Never run `git add .` or `git push`.
* Never commit directly to `main` without explicit user approval.
* After all tests pass, run `git status` and `git diff --stat`, then present the exact list of changed files and a suggested `git add <files>` + `git commit` command for the user to run.

## Documentation Rules
* Automatically update `README.md` whenever a change adds, removes, or modifies CLI flags, interactive menu options, `rules.json` structure, or safety exclusions.
* Do NOT edit `README.md` for internal refactors, test-only changes, or minor bug fixes that do not alter user-facing behaviour.
* Keep `README.md` concise, strictly British English, and free of em dashes or personal data.