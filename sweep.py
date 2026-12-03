"""Sweep: safe, reversible Windows command-line file organiser."""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import uuid

from clustering import (
    CandidateCluster,
    apply_clusters_to_plan,
    discover_clusters,
    normalise_kebab_filename,
    normalise_kebab_stem,
    validate_folder_name,
)

SHORTCUT_EXTENSIONS = frozenset({".lnk", ".url", ".ini"})
EXCLUDED_EXTENSIONS = SHORTCUT_EXTENSIONS | frozenset({".rdp", ".key", ".pem"})
PARTIAL_EXTENSIONS = frozenset({".crdownload", ".part", ".tmp", ".opdownload"})
PROJECT_MARKER_FILES = frozenset({"pyproject.toml", "package.json"})
PROJECT_MARKER_EXTS = frozenset({".blend", ".aep", ".prproj"})
MIN_AGE_SECONDS = 24 * 60 * 60

FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
CLOUD_PLACEHOLDER_MASK = FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
LOCK_ERROR_CODES = frozenset({5, 32, 33})

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
_kernel32.GetFileAttributesW.restype = wintypes.DWORD
_kernel32.CreateFileW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
    wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
]
_kernel32.CreateFileW.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def user_profile_dir() -> Path:
    """Return the current user's profile directory."""
    env_profile = os.environ.get("USERPROFILE")
    return Path(env_profile) if env_profile else Path.home()


def default_targets() -> list[Path]:
    """Return the default v1 top-level folders to organise."""
    profile = user_profile_dir()
    return [profile / "Downloads", profile / "Desktop", profile / "Documents"]


def default_log_dir() -> Path:
    """Return the default directory for write-ahead undo logs."""
    return user_profile_dir() / ".sweep" / "logs"


def default_rules_path() -> Path:
    """Return the default rules.json path alongside sweep.py."""
    return Path(__file__).resolve().parent / "rules.json"


def _norm_path(path: Path) -> str:
    return os.path.normcase(str(path.resolve(strict=False)))


def is_system_path(path: Path, allow_temp_subdir: bool = False) -> bool:
    """Return True if path lies inside a protected Windows system directory."""
    resolved = path.resolve(strict=False)
    norm = _norm_path(resolved)
    parts_lower = [part.lower() for part in resolved.parts]

    always_blocked = [
        os.environ.get("SystemRoot", r"C:\Windows"),
        os.environ.get("WINDIR", r"C:\Windows"),
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
    ]
    for raw in always_blocked:
        base = _norm_path(Path(raw))
        if norm == base or norm.startswith(base + os.sep):
            return True
    if len(parts_lower) >= 2 and parts_lower[1] in {"windows", "program files", "program files (x86)"}:
        return True

    if allow_temp_subdir:
        temp_base = _norm_path(Path(tempfile.gettempdir()))
        if norm.startswith(temp_base + os.sep):
            return False

    if "appdata" in parts_lower:
        return True
    for env_key in ("APPDATA", "LOCALAPPDATA"):
        raw = os.environ.get(env_key, "")
        if raw:
            base = _norm_path(Path(raw))
            if norm == base or norm.startswith(base + os.sep):
                return True
    return False


def get_file_attributes(path: Path) -> int:
    """Fetch Windows file attributes via GetFileAttributesW."""
    return int(_kernel32.GetFileAttributesW(str(path)))


def is_cloud_placeholder(path: Path) -> bool:
    """Return True for OneDrive cloud-only placeholder files."""
    attrs = get_file_attributes(path)
    return attrs != INVALID_FILE_ATTRIBUTES and bool(attrs & CLOUD_PLACEHOLDER_MASK)


def is_file_locked(path: Path) -> bool:
    """Return True if another process holds an open or conflicting handle."""
    handle = _kernel32.CreateFileW(
        str(path), GENERIC_READ, 0, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None
    )
    if handle == INVALID_HANDLE_VALUE:
        return ctypes.get_last_error() in LOCK_ERROR_CODES
    _kernel32.CloseHandle(handle)
    return False


def detect_project_marker(target: Path) -> str | None:
    """Return the first active project marker found directly inside target."""
    try:
        entries = sorted(os.scandir(target), key=lambda e: e.name.lower())
    except OSError:
        return None
    for entry in entries:
        lower = entry.name.lower()
        if lower == ".git":
            return entry.name
        if entry.is_file(follow_symlinks=False):
            if lower in PROJECT_MARKER_FILES or Path(lower).suffix in PROJECT_MARKER_EXTS:
                return entry.name
    return None


@dataclass(frozen=True)
class RuleSet:
    """Ordered title-keyword and file-extension rules."""

    title_rules: list[tuple[str, list[re.Pattern[str]]]]
    ext_rules: list[tuple[str, list[str]]]


def _validate_folder_name(name: str, field_name: str) -> str:
    return validate_folder_name(name, field_name)


def _collision_key(path: Path) -> str:
    return os.path.normcase(str(path)).casefold()


def load_rules(rules_path: Path) -> RuleSet:
    """Load ordered title and extension rules from a JSON file."""
    data = json.loads(rules_path.read_text(encoding="utf-8"))
    raw_ext = data.get("rules")
    if not isinstance(raw_ext, list):
        raise ValueError("rules.json must contain a 'rules' list.")

    raw_title = data.get("title_rules", [])
    if not isinstance(raw_title, list):
        raise ValueError("rules.json 'title_rules' must be a list when present.")

    title_rules: list[tuple[str, list[re.Pattern[str]]]] = []
    for item in raw_title:
        bucket = _validate_folder_name(str(item.get("bucket", item.get("category", ""))), "bucket")
        patterns = []
        for kw in item.get("keywords", []):
            parts = [re.escape(part) for part in str(kw).strip().lower().split() if part]
            if parts:
                expr = r"[^a-z0-9]+".join(parts)
                patterns.append(re.compile(rf"(?<![a-z0-9]){expr}(?![a-z0-9])", re.IGNORECASE))
        title_rules.append((bucket, patterns))

    ext_rules: list[tuple[str, list[str]]] = []
    for item in raw_ext:
        category = _validate_folder_name(str(item["category"]), "category")
        exts = [
            "*" if str(e).strip() == "*" else (f".{str(e).strip().lower().lstrip('.')}")
            for e in item.get("extensions", [])
        ]
        ext_rules.append((category, exts))
    return RuleSet(title_rules=title_rules, ext_rules=ext_rules)


def match_rule(path: Path, rules: RuleSet | list[tuple[str, list[str]]]) -> tuple[str | None, str]:
    """Return (destination_folder, rule_label) evaluating title rules before extensions."""
    if isinstance(rules, RuleSet):
        stem = path.stem
        for bucket, patterns in rules.title_rules:
            if any(pat.search(stem) for pat in patterns):
                return bucket, f"Title: {bucket}"
        ext_rules = rules.ext_rules
    else:
        ext_rules = rules

    suffix = path.suffix.lower()
    for category, extensions in ext_rules:
        if "*" in extensions or (suffix and suffix in extensions):
            return category, f"Ext: {category}"
    return None, "-"


def resolve_collision(dest: Path, reserved: set[str]) -> Path:
    """Return a non-colliding destination path using Windows-style numbering."""
    candidate = dest
    counter = 1
    while candidate.exists() or _collision_key(candidate) in reserved:
        candidate = dest.with_name(f"{dest.stem} ({counter}){dest.suffix}")
        counter += 1
    reserved.add(_collision_key(candidate))
    return candidate


def write_json_atomic(path: Path, payload: dict) -> None:
    """Atomically write JSON via a staging file without calling unlink."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stage_path = path.with_suffix(".json.stage")
    stage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(stage_path, path)


def _skip_record(src: Path, reason: str) -> dict:
    return {
        "source": str(src), "destination": "", "category": "",
        "rule": "-", "status": "skipped", "reason": reason,
    }


def _evaluate_entry(
    entry: os.DirEntry[str],
    target: Path,
    rules: RuleSet | list[tuple[str, list[str]]],
    now_ts: float,
    reserved: set[str],
    project_marker: str | None,
    allow_temp_subdir: bool,
    canonical_folders: dict[tuple[str, str], str] | None = None,
    kebab_case: bool = False,
) -> dict | None:
    """Evaluate one top-level entry and return a plan record, or None for folders."""
    if entry.is_dir(follow_symlinks=False):
        return None
    src = Path(entry.path)
    if entry.is_symlink():
        return _skip_record(src, "Symbolic link")
    if src.name.startswith("~$"):
        return _skip_record(src, "Temporary Microsoft Office file (~$)")
    if project_marker is not None:
        return _skip_record(src, f"Project-safe mode: marker '{project_marker}' present")
    if is_system_path(src, allow_temp_subdir=allow_temp_subdir):
        return _skip_record(src, "Protected system path")

    ext = src.suffix.lower()
    if ext in EXCLUDED_EXTENSIONS:
        return _skip_record(src, f"Excluded file type ({ext})")
    if ext in PARTIAL_EXTENSIONS:
        return _skip_record(src, f"Partial download ({ext})")
    # Check cloud attributes before opening any handle to avoid triggering hydration.
    if is_cloud_placeholder(src):
        return _skip_record(src, "OneDrive cloud-only placeholder")

    try:
        stat_result = entry.stat(follow_symlinks=False)
    except OSError as exc:
        return _skip_record(src, f"Unable to stat file: {exc}")

    if (now_ts - stat_result.st_mtime) < MIN_AGE_SECONDS:
        return _skip_record(src, "Modified within last 24 hours")
    if is_file_locked(src):
        return _skip_record(src, "File locked by another process")

    category, rule_label = match_rule(src, rules)
    if category is None:
        return _skip_record(src, "No matching rule")

    if canonical_folders is not None:
        folder_key = (_collision_key(target), category.casefold())
        category = canonical_folders.setdefault(folder_key, category)

    dest_name = normalise_kebab_filename(src.name) if kebab_case else src.name
    planned_dest = resolve_collision(target / category / dest_name, reserved)
    return {
        "source": str(src), "destination": str(planned_dest),
        "category": category, "rule": rule_label, "status": "planned", "reason": "",
    }


def build_plan(
    targets: list[Path],
    rules: RuleSet | list[tuple[str, list[str]]],
    now_ts: float | None = None,
    allow_temp_sandbox: bool = False,
    kebab_case: bool = False,
) -> tuple[list[dict], list[str]]:
    """Scan top-level files across targets and return plan items and notices."""
    current_ts = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    reserved: set[str] = set()
    canonical_folders: dict[tuple[str, str], str] = {}
    items: list[dict] = []
    notices: list[str] = []

    for raw_target in targets:
        target = raw_target.resolve(strict=False)
        if not target.exists() or not target.is_dir():
            notices.append(f"Target folder not found, skipped: {target}")
            continue
        if is_system_path(target, allow_temp_subdir=allow_temp_sandbox):
            notices.append(f"Protected system target skipped: {target}")
            continue

        marker = detect_project_marker(target)
        try:
            entries = sorted(os.scandir(target), key=lambda e: e.name.lower())
        except OSError as exc:
            notices.append(f"Unable to read folder {target}: {exc}")
            continue
        for entry in entries:
            rec = _evaluate_entry(
                entry, target, rules, current_ts, reserved,
                marker, allow_temp_sandbox, canonical_folders, kebab_case=kebab_case,
            )
            if rec is not None:
                items.append(rec)
    return items, notices


def format_plan_report(items: list[dict], notices: list[str], dry_run: bool) -> str:
    """Format the planned moves table and per-category summary."""
    lines = ["DRY-RUN PREVIEW (no disk changes made)" if dry_run else "SWEEP EXECUTION PLAN"]
    lines.extend(f"Notice: {n}" for n in notices)
    if not items:
        lines.append("No loose top-level files found.")
        return "\n".join(lines)

    headers = ("Source", "Destination", "Rule", "Status")
    rows, counts, skipped = [], {}, 0
    for item in items:
        if item["status"] == "planned":
            bucket = item.get("category") or item["rule"]
            counts[bucket] = counts.get(bucket, 0) + 1
            status_text = "Planned"
        else:
            skipped += 1
            status_text = f"Skipped: {item['reason']}"
        rows.append((item["source"], item["destination"] or "-", item["rule"], status_text))

    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(4)]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines.extend(["", fmt.format(*headers), "  ".join("-" * w for w in widths)])
    lines.extend(fmt.format(*r) for r in rows)
    lines.extend(["", "Summary by category:"])
    if counts:
        lines.extend(f"  {cat}: {cnt}" for cat, cnt in sorted(counts.items()))
    else:
        lines.append("  No files scheduled to move.")
    lines.append(f"  Skipped: {skipped}")
    return "\n".join(lines)


def apply_plan(
    items: list[dict], targets: list[Path], rules_path: Path, log_dir: Path
) -> tuple[str | None, dict[str, int]]:
    """Execute planned moves using write-ahead logging to log_dir."""
    planned = [item for item in items if item["status"] == "planned"]
    pre_skipped = sum(1 for item in items if item["status"] == "skipped")
    summary = {"committed": 0, "skipped": pre_skipped, "failed": 0}
    if not planned:
        return None, summary

    run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
    log_path = log_dir / f"{run_id}.json"
    entries = [
        {
            "index": idx, "source": item["source"], "destination": item["destination"],
            "rule": item["rule"], "status": "pending", "reason": "", "updated_at": utc_now_iso(),
        }
        for idx, item in enumerate(planned)
    ]
    log_payload = {
        "run_id": run_id, "created_at": utc_now_iso(),
        "targets": [str(t) for t in targets], "rules_path": str(rules_path),
        "status": "in_progress", "entries": entries,
    }
    write_json_atomic(log_path, log_payload)

    for entry in entries:
        src, dest = Path(entry["source"]), Path(entry["destination"])
        if not src.exists():
            entry.update(status="skipped", reason="Source file disappeared before move", updated_at=utc_now_iso())
            summary["skipped"] += 1
            write_json_atomic(log_path, log_payload)
            continue
        if is_file_locked(src):
            entry.update(status="skipped", reason="File became locked before move", updated_at=utc_now_iso())
            summary["skipped"] += 1
            write_json_atomic(log_path, log_payload)
            continue
        if dest.exists():
            dest = resolve_collision(dest, set())
            entry.update(destination=str(dest), updated_at=utc_now_iso())
            write_json_atomic(log_path, log_payload)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(src), str(dest))
            entry["status"] = "committed"
            summary["committed"] += 1
        except OSError as exc:
            entry["status"] = "failed"
            entry["reason"] = str(exc)
            summary["failed"] += 1
        entry["updated_at"] = utc_now_iso()
        write_json_atomic(log_path, log_payload)

    log_payload["status"] = "completed_with_errors" if summary["failed"] else "completed"
    log_payload["completed_at"] = utc_now_iso()
    write_json_atomic(log_path, log_payload)
    return run_id, summary


def _select_log_file(log_dir: Path, run_id: str | None) -> Path:
    if not log_dir.exists():
        raise FileNotFoundError(f"No undo log directory found at {log_dir}")
    if run_id is not None:
        candidate = log_dir / f"{run_id}.json"
        if not candidate.exists():
            raise FileNotFoundError(f"Run log not found: {candidate}")
        return candidate
    for log_file in sorted(log_dir.glob("*.json"), reverse=True):
        if json.loads(log_file.read_text(encoding="utf-8")).get("status") != "undone":
            return log_file
    raise FileNotFoundError("No active run logs available to undo.")


def undo_run(log_dir: Path, run_id: str | None = None) -> tuple[str, dict[str, int]]:
    """Reverse a logged run, recovering safely from mid-run crashes."""
    log_path = _select_log_file(log_dir, run_id)
    log_payload = json.loads(log_path.read_text(encoding="utf-8"))
    resolved_id = str(log_payload["run_id"])
    summary = {"restored": 0, "already_in_place": 0, "skipped": 0, "failed": 0}

    for entry in reversed(log_payload.get("entries", [])):
        if entry.get("status") not in {"committed", "pending"}:
            summary["skipped"] += 1
            continue
        src, dest = Path(entry["source"]), Path(entry["destination"])
        if dest.exists():
            restore_target = resolve_collision(src, set()) if src.exists() else src
            note = f"Original path occupied; restored as {restore_target.name}" if src.exists() else ""
            try:
                restore_target.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(dest), str(restore_target))
                entry.update(status="undone", reason=note)
                summary["restored"] += 1
            except OSError as exc:
                entry["reason"] = f"Undo failed: {exc}"
                summary["failed"] += 1
        elif src.exists():
            entry.update(status="undone", reason="Already at source (pending move had not occurred)")
            summary["already_in_place"] += 1
        else:
            entry["reason"] = "Neither source nor destination exists"
            summary["failed"] += 1
        entry["updated_at"] = utc_now_iso()
        write_json_atomic(log_path, log_payload)

    log_payload["status"] = "undo_partial" if summary["failed"] else "undone"
    log_payload["undone_at"] = utc_now_iso()
    write_json_atomic(log_path, log_payload)
    return resolved_id, summary


def _is_interactive_session(raw_argv: list[str]) -> bool:
    """Return True when Sweep starts with no arguments in an interactive terminal."""
    if raw_argv or not sys.stdin.isatty():
        return False
    return sys.stdout.isatty() or isinstance(sys.stdout, io.StringIO)


def _summarise_loose_files(items: list[dict]) -> tuple[list[tuple[str, int]], int, int]:
    """Return sorted extension counts, planned count, and skipped count."""
    ext_counts: dict[str, int] = {}
    planned = 0
    skipped = 0
    for item in items:
        suffix = Path(item["source"]).suffix.lower() or "[no ext]"
        ext_counts[suffix] = ext_counts.get(suffix, 0) + 1
        if item["status"] == "planned":
            planned += 1
        else:
            skipped += 1
    ordered = sorted(ext_counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return ordered, planned, skipped


def _print_interactive_header(
    targets: list[Path],
    items: list[dict],
    notices: list[str],
    cluster_count: int = 0,
    approved_count: int = 0,
    kebab_case: bool = False,
) -> None:
    """Display target folders, loose file breakdown, and numbered menu."""
    ext_counts, planned, skipped = _summarise_loose_files(items)
    print("\n=== Sweep v3 Interactive Mode ===")
    print("Current target folder(s):")
    for target in targets:
        resolved = target.resolve(strict=False)
        marker = "" if resolved.exists() and resolved.is_dir() else " (not found)"
        print(f"  - {resolved}{marker}")
    for notice in notices:
        print(f"Notice: {notice}")
    breakdown = ", ".join(f"{ext}: {cnt}" for ext, cnt in ext_counts) if ext_counts else "none"
    print(f"\nLoose files found: {planned} planned, {skipped} skipped")
    print(f"File types: {breakdown}")
    if cluster_count:
        print(f"Suggested file groups: {cluster_count} found ({approved_count} selected for this run)")
    kebab_state = "ON" if kebab_case else "OFF"
    print("\nChoose an option:")
    print("  1. Preview full move plan")
    print("  2. Apply move plan")
    print("  3. Undo a previous run")
    print("  4. Change target folder")
    print("  5. Review suggested file groups")
    print(f"  6. Kebab-case renaming: {kebab_state}")
    print("  7. Exit")


def _interactive_undo(log_dir: Path) -> None:
    """List recent run logs by number and undo the selected run."""
    if not log_dir.exists():
        print(f"No undo logs found in {log_dir}.")
        return
    recent: list[tuple[str, str, int, str]] = []
    for log_file in sorted(log_dir.glob("*.json"), reverse=True)[:10]:
        try:
            payload = json.loads(log_file.read_text(encoding="utf-8"))
            recent.append((
                str(payload["run_id"]),
                str(payload.get("status", "unknown")),
                len(payload.get("entries", [])),
                str(payload.get("created_at", ""))[:19],
            ))
        except (OSError, json.JSONDecodeError, KeyError):
            continue
    if not recent:
        print("No undo logs available.")
        return

    print("\nRecent runs:")
    for idx, (rid, status, count, created) in enumerate(recent, start=1):
        print(f"  {idx}. {rid} [{status}] ({count} moves, {created})")
    print("  0. Cancel")
    try:
        choice = input("Select a run number to undo: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nUndo cancelled.")
        return
    if choice in {"", "0"}:
        print("Undo cancelled.")
        return
    if not choice.isdigit() or not (1 <= int(choice) <= len(recent)):
        print("Invalid selection.")
        return
    selected_id = recent[int(choice) - 1][0]
    undone_id, summary = undo_run(log_dir, selected_id)
    print(
        f"Undo complete for run {undone_id}: {summary['restored']} restored, "
        f"{summary['already_in_place']} already at source, "
        f"{summary['skipped']} skipped, {summary['failed']} failed."
    )


def _interactive_change_target(
    current_targets: list[Path], current_allow_temp: bool
) -> tuple[list[Path], bool]:
    """Prompt the user to switch between default folders or a custom path."""
    profile = user_profile_dir()
    print("\nSelect target folder:")
    print("  1. Downloads")
    print("  2. Desktop")
    print("  3. Documents")
    print("  4. All defaults (Downloads, Desktop, Documents)")
    print("  5. Custom path")
    print("  0. Cancel")
    try:
        choice = input("Select option: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nTarget change cancelled.")
        return current_targets, current_allow_temp
    presets = {
        "1": [profile / "Downloads"],
        "2": [profile / "Desktop"],
        "3": [profile / "Documents"],
        "4": default_targets(),
    }
    if choice in presets:
        return presets[choice], False
    if choice == "5":
        try:
            raw_path = input("Enter folder path: ").strip().strip('"')
        except (EOFError, KeyboardInterrupt):
            print("\nTarget change cancelled.")
            return current_targets, current_allow_temp
        if not raw_path:
            print("No path entered.")
            return current_targets, current_allow_temp
        candidate = Path(raw_path).resolve(strict=False)
        if not candidate.exists() or not candidate.is_dir():
            print(f"Folder not found: {candidate}")
            return current_targets, current_allow_temp
        if is_system_path(candidate, allow_temp_subdir=True):
            print(f"Protected system folder cannot be targeted: {candidate}")
            return current_targets, current_allow_temp
        return [candidate], True
    if choice not in {"", "0"}:
        print("Invalid selection.")
    return current_targets, current_allow_temp


def save_clusters_to_rules(rules_path: Path, clusters: list[CandidateCluster]) -> list[str]:
    """Atomically append approved clusters as title_rules in rules.json."""
    if not clusters:
        return []
    data = json.loads(rules_path.read_text(encoding="utf-8"))
    title_rules = data.get("title_rules")
    if title_rules is None:
        title_rules = []
        data["title_rules"] = title_rules
    if not isinstance(title_rules, list):
        raise ValueError("rules.json 'title_rules' must be a list.")

    saved_labels: list[str] = []
    for cluster in clusters:
        bucket = _validate_folder_name(cluster.label, "bucket")
        keyword_phrase = " ".join(cluster.keywords).lower()
        existing = next(
            (entry for entry in title_rules
             if str(entry.get("bucket", entry.get("category", ""))).casefold() == bucket.casefold()),
            None,
        )
        if existing is not None:
            kws = [str(k).lower() for k in existing.get("keywords", [])]
            if keyword_phrase not in kws:
                existing.setdefault("keywords", []).append(keyword_phrase)
                saved_labels.append(bucket)
        else:
            title_rules.append({"bucket": bucket, "keywords": [keyword_phrase]})
            saved_labels.append(bucket)

    if saved_labels:
        write_json_atomic(rules_path, data)
    return saved_labels


def _cluster_key(cluster: CandidateCluster) -> tuple[str, tuple[str, ...]]:
    return (_collision_key(cluster.target), cluster.keywords)


def _interactive_review_clusters(
    discovered: list[CandidateCluster],
    approved_keys: set[tuple[str, tuple[str, ...]]],
    rules_path: Path,
) -> None:
    """Display suggested file groups and let the user select or save them."""
    if not discovered:
        print("\nNo suggested file groups (3 or more similarly named files) found.")
        return

    print("\nSuggested file groups (3+ similarly named files):")
    for idx, cluster in enumerate(discovered, start=1):
        status = " [selected]" if _cluster_key(cluster) in approved_keys else ""
        samples = ", ".join(cluster.sample_names)
        print(
            f"  {idx}. Move {len(cluster.item_indices)} files in {cluster.target.name} "
            f"into '{cluster.label}'{status}"
        )
        print(f"     Examples: {samples}")
    print("  0. Go back")
    try:
        raw = input(
            "Select group numbers to use for this run (e.g. 1 or 1,2, 'all', or 0 to go back): "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nCluster review cancelled.")
        return
    if raw in {"", "0"}:
        print("Cluster review cancelled.")
        return

    selected: list[CandidateCluster] = []
    if raw == "all":
        selected = list(discovered)
    else:
        tokens = [part.strip() for part in raw.split(",") if part.strip()]
        seen_idx: set[int] = set()
        for tok in tokens:
            if not tok.isdigit() or not (1 <= int(tok) <= len(discovered)):
                print(f"Invalid selection: {tok}")
                return
            num = int(tok)
            if num not in seen_idx:
                seen_idx.add(num)
                selected.append(discovered[num - 1])

    for cluster in selected:
        approved_keys.add(_cluster_key(cluster))
    print(
        f"Selected {len(selected)} file group(s) for this run "
        "(use option 1 to preview or option 2 to apply)."
    )

    try:
        save_ans = input("Save selected group(s) to rules.json for future runs too? (y/n): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nSkipped saving to rules.json.")
        return
    if save_ans in {"y", "yes"}:
        try:
            saved = save_clusters_to_rules(rules_path, selected)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Unable to save rules to {rules_path}: {exc}")
            return
        if saved:
            print(f"Saved rule(s) to {rules_path}: {', '.join(saved)}")
        else:
            print("Selected group rule(s) already exist in rules.json.")


def run_interactive(
    targets: list[Path],
    rules_path: Path,
    log_dir: Path,
    allow_temp_sandbox: bool = False,
    kebab_case: bool = False,
) -> int:
    """Run the numbered interactive terminal menu loop."""
    current_targets = list(targets)
    allow_temp = allow_temp_sandbox
    approved_keys: set[tuple[str, tuple[str, ...]]] = set()
    while True:
        try:
            rules = load_rules(rules_path)
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
            print(f"Error loading rules from {rules_path}: {exc}", file=sys.stderr)
            return 1

        items, notices = build_plan(
            current_targets, rules, allow_temp_sandbox=allow_temp, kebab_case=kebab_case
        )
        discovered = discover_clusters(items)
        active_clusters = [c for c in discovered if _cluster_key(c) in approved_keys]
        if active_clusters:
            apply_clusters_to_plan(items, active_clusters, resolve_collision, kebab_case=kebab_case)

        _print_interactive_header(
            current_targets, items, notices,
            cluster_count=len(discovered), approved_count=len(active_clusters),
            kebab_case=kebab_case,
        )
        try:
            choice = input("Enter choice (1-7): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting Sweep.")
            return 0

        if choice == "1":
            print("")
            print(format_plan_report(items, notices, dry_run=True))
        elif choice == "2":
            planned_count = sum(1 for item in items if item["status"] == "planned")
            if planned_count == 0:
                print("No files scheduled to move.")
                continue
            try:
                confirm = input(
                    f"Proceed to move {planned_count} file(s)? Type 'yes' to confirm: "
                ).strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("\nMove cancelled.")
                continue
            if confirm not in {"y", "yes"}:
                print("Move cancelled.")
                continue
            run_id, summary = apply_plan(items, current_targets, rules_path, log_dir)
            approved_keys.clear()
            if run_id is None:
                print("No files moved.")
            else:
                print(
                    f"Apply complete (run {run_id}): {summary['committed']} committed, "
                    f"{summary['skipped']} skipped, {summary['failed']} failed."
                )
                print(f"Undo log saved to: {log_dir / f'{run_id}.json'}")
        elif choice == "3":
            _interactive_undo(log_dir)
        elif choice == "4":
            new_targets, new_allow = _interactive_change_target(current_targets, allow_temp)
            if new_targets != current_targets or new_allow != allow_temp:
                approved_keys.clear()
            current_targets, allow_temp = new_targets, new_allow
        elif choice == "5":
            _interactive_review_clusters(discovered, approved_keys, rules_path)
        elif choice == "6":
            kebab_case = not kebab_case
            print(f"Kebab-case renaming is now {'ON' if kebab_case else 'OFF'}.")
        elif choice == "7":
            print("Goodbye.")
            return 0
        else:
            print("Invalid choice. Please enter a number from 1 to 7.")


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for Sweep."""
    parser = argparse.ArgumentParser(prog="sweep", description="Safe, reversible Windows file organiser.")
    parser.add_argument("--apply", action="store_true", help="Execute planned moves (default is dry-run).")
    parser.add_argument("--target", action="append", dest="targets", help="Target folder to scan (repeatable).")
    parser.add_argument("--rules", type=Path, default=default_rules_path(), help="Path to rules.json.")
    parser.add_argument("--log-dir", type=Path, default=None, help="Override directory for undo logs.")
    parser.add_argument(
        "--kebab",
        action="store_true",
        help="Normalise destination filenames to lowercase kebab-case (opt-in).",
    )

    subparsers = parser.add_subparsers(dest="command")
    undo_parser = subparsers.add_parser("undo", help="Reverse a previously applied run.")
    undo_parser.add_argument("--run", dest="run_id", default=None, help="Specific run ID to undo.")
    undo_parser.add_argument("--log-dir", type=Path, default=argparse.SUPPRESS, help="Override undo log directory.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for the Sweep CLI."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    raw_argv = sys.argv[1:] if argv is None else argv
    if _is_interactive_session(raw_argv):
        return run_interactive(default_targets(), default_rules_path(), default_log_dir())

    args = build_parser().parse_args(raw_argv)
    log_dir = args.log_dir if getattr(args, "log_dir", None) else default_log_dir()

    if args.command == "undo":
        try:
            undone_id, summary = undo_run(log_dir, args.run_id)
        except (FileNotFoundError, json.JSONDecodeError, KeyError, OSError) as exc:
            print(f"Undo error: {exc}", file=sys.stderr)
            return 1
        print(
            f"Undo complete for run {undone_id}: {summary['restored']} restored, "
            f"{summary['already_in_place']} already at source, "
            f"{summary['skipped']} skipped, {summary['failed']} failed."
        )
        return 1 if summary["failed"] else 0

    explicit_targets = bool(args.targets)
    targets = [Path(t) for t in args.targets] if explicit_targets else default_targets()
    if explicit_targets:
        missing = [str(t) for t in targets if not t.exists() or not t.is_dir()]
        if missing:
            print(f"Error: target folder not found: {', '.join(missing)}", file=sys.stderr)
            return 1

    try:
        rules = load_rules(args.rules)
    except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
        print(f"Error loading rules from {args.rules}: {exc}", file=sys.stderr)
        return 1

    items, notices = build_plan(
        targets, rules, allow_temp_sandbox=explicit_targets, kebab_case=args.kebab
    )
    print(format_plan_report(items, notices, dry_run=not args.apply))
    if not args.apply:
        return 0

    run_id, summary = apply_plan(items, targets, args.rules, log_dir)
    print("")
    if run_id is None:
        print(f"Apply complete: 0 moved, {summary['skipped']} skipped, 0 failed.")
        return 0
    print(
        f"Apply complete (run {run_id}): {summary['committed']} committed, "
        f"{summary['skipped']} skipped, {summary['failed']} failed."
    )
    print(f"Undo log saved to: {log_dir / f'{run_id}.json'}")
    return 1 if summary["failed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
