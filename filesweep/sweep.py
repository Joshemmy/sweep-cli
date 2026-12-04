"""Sweep: safe, reversible Windows command-line file organiser."""

from __future__ import annotations

import argparse
import ctypes
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime, timezone
import importlib.metadata
import importlib.resources
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import uuid

from .clustering import (
    CandidateCluster,
    FOLDER_PROJECT_MARKERS,
    PROJECT_MARKER_EXTS,
    apply_clusters_to_plan,
    build_existing_folder_index,
    detect_folder_project_marker,
    discover_clusters,
    is_cloud_sync_folder_name,
    match_existing_folder,
    normalise_kebab_filename,
    normalise_kebab_folder_name,
    normalise_kebab_stem,
    validate_folder_name,
)

SHORTCUT_EXTENSIONS = frozenset({".lnk", ".url", ".ini"})
EXCLUDED_EXTENSIONS = SHORTCUT_EXTENSIONS | frozenset({".rdp", ".key", ".pem"})
PARTIAL_EXTENSIONS = frozenset({".crdownload", ".part", ".tmp", ".opdownload"})
PROJECT_MARKER_FILES = frozenset({"pyproject.toml", "package.json"})
MIN_AGE_SECONDS = 24 * 60 * 60

FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
CLOUD_PLACEHOLDER_MASK = FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF

GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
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
FALLBACK_VERSION = "3.0.2"

DEFAULT_RULES_DATA: dict[str, list[dict[str, object]]] = {
    "title_rules": [
        {"bucket": "Receipts", "keywords": ["receipt", "invoice"]},
        {"bucket": "Presentations", "keywords": ["slide", "slides", "presentation", "deck"]},
        {"bucket": "Transcripts", "keywords": ["transcription", "transcript"]},
        {"bucket": "Diagrams", "keywords": ["dfd", "flowchart", "architecture", "schematic"]},
        {"bucket": "Projects", "keywords": ["cabanca", "vccn", "nocopo"]},
    ],
    "rules": [
        {
            "category": "Documents",
            "extensions": [
                ".pdf", ".doc", ".docx", ".txt", ".rtf", ".odt", ".xls", ".xlsx",
                ".csv", ".ppt", ".pptx", ".ods", ".odp", ".md", ".epub", ".html",
                ".htm", ".drawio", ".thmx",
            ],
        },
        {
            "category": "Images",
            "extensions": [
                ".jpg", ".jpeg", ".jfif", ".png", ".gif", ".bmp", ".webp",
                ".svg", ".ico", ".tif", ".tiff", ".heic", ".raw",
            ],
        },
        {
            "category": "Video",
            "extensions": [
                ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm",
                ".m4v", ".mpeg", ".mpg", ".srt",
            ],
        },
        {
            "category": "Audio",
            "extensions": [".mp3", ".wav", ".flac", ".aac", ".ogg", ".wma", ".m4a", ".opus"],
        },
        {
            "category": "Archives",
            "extensions": [".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".iso"],
        },
        {
            "category": "Installers",
            "extensions": [".exe", ".msi", ".msix", ".msixbundle", ".appx", ".apk", ".apkm", ".whl"],
        },
        {
            "category": "Other",
            "extensions": ["*"],
        },
    ],
}


def get_version() -> str:
    """Return the installed package version or fallback version string."""
    try:
        return importlib.metadata.version("filesweep-cli")
    except importlib.metadata.PackageNotFoundError:
        return FALLBACK_VERSION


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


def _is_path_locked(path: Path, flags: int) -> bool:
    """Return True if another process holds a conflicting handle on path."""
    handle = _kernel32.CreateFileW(
        str(path), GENERIC_READ, 0, None, OPEN_EXISTING, flags, None
    )
    if handle == INVALID_HANDLE_VALUE:
        return ctypes.get_last_error() in LOCK_ERROR_CODES
    _kernel32.CloseHandle(handle)
    return False


def is_file_locked(path: Path) -> bool:
    """Return True if another process holds an open or conflicting handle on a file."""
    return _is_path_locked(path, FILE_ATTRIBUTE_NORMAL)


def is_folder_locked(path: Path) -> bool:
    """Return True if another process holds an open handle or working directory in path."""
    return _is_path_locked(path, FILE_FLAG_BACKUP_SEMANTICS)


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


def _parse_rules_data(data: dict) -> RuleSet:
    """Validate and compile ordered title and extension rules from a parsed mapping."""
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


def load_default_rules() -> RuleSet:
    """Load bundled rules.json via importlib.resources, falling back to embedded defaults."""
    try:
        resource = importlib.resources.files("filesweep").joinpath("rules.json")
        data = json.loads(resource.read_text(encoding="utf-8"))
        return _parse_rules_data(data)
    except (FileNotFoundError, ModuleNotFoundError, OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
        return _parse_rules_data(DEFAULT_RULES_DATA)


def load_rules(rules_path: Path | None = None) -> RuleSet:
    """Load ordered title and extension rules from rules_path or bundled defaults."""
    if rules_path is None:
        return load_default_rules()
    data = json.loads(rules_path.read_text(encoding="utf-8"))
    return _parse_rules_data(data)


def match_title_rule(path: Path, rules: RuleSet | list[tuple[str, list[str]]]) -> tuple[str | None, str]:
    """Evaluate custom title_rules and return (bucket, rule_label) or (None, '-')."""
    if isinstance(rules, RuleSet):
        stem = path.stem
        for bucket, patterns in rules.title_rules:
            if any(pat.search(stem) for pat in patterns):
                return bucket, f"Title: {bucket}"
    return None, "-"


def match_ext_rule(path: Path, rules: RuleSet | list[tuple[str, list[str]]]) -> tuple[str | None, str]:
    """Evaluate extension fallback rules and return (category, rule_label) or (None, '-')."""
    ext_rules = rules.ext_rules if isinstance(rules, RuleSet) else rules
    suffix = path.suffix.lower()
    for category, extensions in ext_rules:
        if "*" in extensions or (suffix and suffix in extensions):
            return category, f"Ext: {category}"
    return None, "-"


def match_rule(path: Path, rules: RuleSet | list[tuple[str, list[str]]]) -> tuple[str | None, str]:
    """Return (destination_folder, rule_label) evaluating title rules before extensions."""
    bucket, label = match_title_rule(path, rules)
    if bucket is not None:
        return bucket, label
    return match_ext_rule(path, rules)


def _ignored_fallback_categories(rules: RuleSet | list[tuple[str, list[str]]]) -> set[str]:
    """Return case-folded generic fallback category names from rules."""
    ext_rules = rules.ext_rules if isinstance(rules, RuleSet) else rules
    ignored: set[str] = set()
    for category, _ in ext_rules:
        ignored.add(category.casefold())
        ignored.add(normalise_kebab_folder_name(category).casefold())
    return ignored


def resolve_collision(
    dest: Path, reserved: set[str], same_source: Path | None = None
) -> Path:
    """Return a non-colliding destination path using Windows-style numbering."""
    source_key = _collision_key(same_source) if same_source is not None else None
    candidate = dest
    counter = 1
    while (
        _collision_key(candidate) in reserved
        or (candidate.exists() and _collision_key(candidate) != source_key)
    ):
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


def _check_file_safety(
    entry: os.DirEntry[str],
    now_ts: float,
    project_marker: str | None,
    allow_temp_subdir: bool,
) -> dict | None:
    """Return a skip record if a file fails mandatory safety checks, else None."""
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
    return None


def _build_category_move(
    src: Path,
    target: Path,
    category: str,
    rule_label: str,
    dest_name: str,
    reserved: set[str],
    canonical_folders: dict[tuple[str, str], str] | None,
    kebab_case: bool,
) -> dict:
    """Build a planned category-folder move record with collision resolution."""
    if kebab_case:
        category = normalise_kebab_folder_name(category)
    if canonical_folders is not None:
        folder_key = (_collision_key(target), category.casefold())
        category = canonical_folders.setdefault(folder_key, category)
    planned_dest = resolve_collision(target / category / dest_name, reserved)
    return {
        "source": str(src), "destination": str(planned_dest),
        "category": category, "rule": rule_label, "status": "planned",
        "reason": "", "entry_type": "file",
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
    existing_folders: list[tuple[str, frozenset[str]]] | None = None,
) -> dict | None:
    """Evaluate one top-level entry and return a plan record, or None for folders."""
    if entry.is_dir(follow_symlinks=False):
        return None
    skip_rec = _check_file_safety(entry, now_ts, project_marker, allow_temp_subdir)
    if skip_rec is not None:
        return skip_rec

    src = Path(entry.path)
    dest_name = normalise_kebab_filename(src.name) if kebab_case else src.name

    # Layer 1: Custom title_rules from rules.json.
    category, rule_label = match_title_rule(src, rules)
    if category is not None:
        return _build_category_move(
            src, target, category, rule_label, dest_name, reserved, canonical_folders, kebab_case
        )

    # Layer 2: Existing-folder matching (preserving exact on-disk folder name).
    if existing_folders:
        matched_folder = match_existing_folder(src.stem, existing_folders)
        if matched_folder is not None:
            planned_dest = resolve_collision(target / matched_folder / dest_name, reserved)
            return {
                "source": str(src), "destination": str(planned_dest),
                "category": matched_folder, "rule": f"Existing folder: {matched_folder}",
                "status": "planned", "reason": f"existing folder: {matched_folder}",
                "entry_type": "file",
            }

    # Layer 4 (Layer 3 clustering runs over these fallback items in guided sort).
    category, rule_label = match_ext_rule(src, rules)
    if category is None:
        return _skip_record(src, "No matching rule")
    return _build_category_move(
        src, target, category, rule_label, dest_name, reserved, canonical_folders, kebab_case
    )


def _evaluate_rename_file(
    entry: os.DirEntry[str],
    target: Path,
    now_ts: float,
    reserved: set[str],
    project_marker: str | None,
    allow_temp_subdir: bool,
) -> dict:
    """Evaluate one top-level file for in-place kebab-case renaming."""
    skip_rec = _check_file_safety(entry, now_ts, project_marker, allow_temp_subdir)
    if skip_rec is not None:
        skip_rec["entry_type"] = "file"
        return skip_rec

    src = Path(entry.path)
    stem = normalise_kebab_stem(src.stem)
    if not stem:
        rec = _skip_record(src, "Original name preserved (empty or reserved after normalisation)")
        rec["entry_type"] = "file"
        return rec

    dest_name = f"{stem}{src.suffix.lower()}"
    if dest_name == src.name:
        rec = _skip_record(src, "Already in kebab-case")
        rec["entry_type"] = "file"
        return rec

    planned_dest = resolve_collision(target / dest_name, reserved, same_source=src)
    return {
        "source": str(src), "destination": str(planned_dest),
        "category": "File renames", "rule": "Rename: File",
        "status": "planned", "reason": "", "entry_type": "file",
    }


def _evaluate_rename_folder(
    entry: os.DirEntry[str],
    target: Path,
    reserved: set[str],
    project_marker: str | None,
    allow_temp_subdir: bool,
) -> tuple[dict, bool]:
    """Evaluate one top-level subfolder; return (plan_record, is_safe_for_inner_files)."""
    src = Path(entry.path)
    def _unsafe_skip(reason: str) -> tuple[dict, bool]:
        rec = _skip_record(src, reason)
        rec["entry_type"] = "folder"
        return rec, False

    if entry.is_symlink():
        return _unsafe_skip("Symbolic link")
    if is_system_path(src, allow_temp_subdir=allow_temp_subdir):
        return _unsafe_skip("Protected system path")
    if src.name.startswith("."):
        return _unsafe_skip("Hidden or dot folder")
    if src.name.startswith("~$"):
        return _unsafe_skip("Temporary folder (~$)")
    if project_marker is not None:
        return _unsafe_skip(f"Project-safe mode: marker '{project_marker}' present")
    if src.name.lower() in {".git", ".venv", "venv"}:
        return _unsafe_skip(f"Protected project folder ({src.name})")
    if is_cloud_sync_folder_name(src.name):
        return _unsafe_skip(f"Protected cloud-sync root folder ({src.name})")
    if is_cloud_placeholder(src):
        return _unsafe_skip("OneDrive cloud-only placeholder")

    folder_marker, inspect_err = detect_folder_project_marker(src)
    if inspect_err is not None:
        return _unsafe_skip(inspect_err)
    if folder_marker is not None:
        return _unsafe_skip(f"Project folder: marker '{folder_marker}' present")
    if is_folder_locked(src):
        return _unsafe_skip("Folder locked by another process")

    kebab_name = normalise_kebab_stem(src.name)
    if not kebab_name:
        rec = _skip_record(src, "Original name preserved (empty or reserved after normalisation)")
        rec["entry_type"] = "folder"
        return rec, True
    if kebab_name == src.name:
        rec = _skip_record(src, "Already in kebab-case")
        rec["entry_type"] = "folder"
        return rec, True

    planned_dest = resolve_collision(target / kebab_name, reserved, same_source=src)
    return {
        "source": str(src), "destination": str(planned_dest),
        "category": "Folder renames", "rule": "Rename: Folder",
        "status": "planned", "reason": "", "entry_type": "folder",
    }, True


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
        existing_folders = (
            []
            if marker is not None
            else build_existing_folder_index(
                target,
                ignored_categories=_ignored_fallback_categories(rules),
                is_system_path_fn=lambda p: is_system_path(p, allow_temp_subdir=allow_temp_sandbox),
            )
        )
        try:
            entries = sorted(os.scandir(target), key=lambda e: e.name.lower())
        except OSError as exc:
            notices.append(f"Unable to read folder {target}: {exc}")
            continue
        for entry in entries:
            rec = _evaluate_entry(
                entry, target, rules, current_ts, reserved,
                marker, allow_temp_sandbox, canonical_folders,
                kebab_case=kebab_case, existing_folders=existing_folders,
            )
            if rec is not None:
                items.append(rec)
    return items, notices


def _append_unique_rename(
    rec: dict, items: list[dict], seen_entries: set[tuple[str, str]]
) -> None:
    """Append a rename record if its (entry_type, source) has not been queued yet."""
    key = (str(rec.get("entry_type", "file")), _collision_key(Path(rec["source"])))
    if key not in seen_entries:
        seen_entries.add(key)
        items.append(rec)


def build_rename_plan(
    targets: list[Path],
    rename_files: bool = True,
    rename_folders: bool = False,
    now_ts: float | None = None,
    allow_temp_sandbox: bool = False,
) -> tuple[list[dict], list[str]]:
    """Scan targets for in-place kebab-case renaming of files and/or subfolders."""
    current_ts = now_ts if now_ts is not None else datetime.now(timezone.utc).timestamp()
    reserved: set[str] = set()
    seen_targets: set[str] = set()
    seen_entries: set[tuple[str, str]] = set()
    items: list[dict] = []
    notices: list[str] = []

    for raw_target in targets:
        target = raw_target.resolve(strict=False)
        target_key = _collision_key(target)
        if target_key in seen_targets:
            continue
        seen_targets.add(target_key)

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
            is_dir = entry.is_dir(follow_symlinks=False)
            if is_dir and rename_folders:
                folder_rec, is_safe_folder = _evaluate_rename_folder(
                    entry, target, reserved, marker, allow_temp_sandbox
                )
                _append_unique_rename(folder_rec, items, seen_entries)
                if rename_files and is_safe_folder:
                    subfolder = Path(entry.path)
                    try:
                        sub_entries = sorted(os.scandir(subfolder), key=lambda e: e.name.lower())
                    except OSError as exc:
                        notices.append(f"Unable to read subfolder {subfolder}: {exc}")
                        continue
                    for sub_entry in sub_entries:
                        if not sub_entry.is_dir(follow_symlinks=False):
                            file_rec = _evaluate_rename_file(
                                sub_entry, subfolder, current_ts, reserved, None, allow_temp_sandbox
                            )
                            _append_unique_rename(file_rec, items, seen_entries)
            elif not is_dir and rename_files:
                file_rec = _evaluate_rename_file(
                    entry, target, current_ts, reserved, marker, allow_temp_sandbox
                )
                _append_unique_rename(file_rec, items, seen_entries)

    # Order deeper paths and files before shallower folders so forward apply and reverse undo stay valid.
    items.sort(
        key=lambda item: (
            -len(Path(item["source"]).parts),
            0 if item.get("entry_type") != "folder" else 1,
            _collision_key(Path(item["source"])),
        )
    )
    return items, notices


def _format_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    """Render an aligned plain-text table for the given headers and rows."""
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), "  ".join("-" * w for w in widths)]
    lines.extend(fmt.format(*row) for row in rows)
    return lines


def format_skipped_table(skipped_items: list[dict]) -> str:
    """Format skipped items as a separate (Path, Reason) table."""
    if not skipped_items:
        return "SKIPPED ITEMS (0): None."
    rows = [
        (item["source"], str(item.get("reason") or "Skipped"))
        for item in skipped_items
    ]
    lines = [f"SKIPPED ITEMS ({len(skipped_items)})"]
    lines.extend(_format_table(("Path", "Reason"), rows))
    return "\n".join(lines)


def format_plan_report(
    items: list[dict],
    notices: list[str],
    dry_run: bool,
    empty_message: str = "No loose top-level files found.",
    show_skipped: bool = False,
    applied: bool = False,
    skip_hint: str | None = "Run with --show-skipped to list every skipped path.",
) -> str:
    """Format planned or applied changes separately from skipped items."""
    if dry_run:
        header = "DRY-RUN PREVIEW (no disk changes made)"
        action_heading = "PLANNED CHANGES"
        empty_action_msg = "Nothing to move or rename."
        action_statuses = {"planned"}
    elif applied:
        header = "APPLY RESULTS"
        action_heading = "APPLIED CHANGES"
        empty_action_msg = "Nothing was moved or renamed."
        action_statuses = {"committed"}
    else:
        header = "SWEEP EXECUTION PLAN"
        action_heading = "PLANNED CHANGES"
        empty_action_msg = "Nothing to move or rename."
        action_statuses = {"planned"}

    lines = [header]
    lines.extend(f"Notice: {n}" for n in notices)
    if not items:
        lines.append(empty_message)

    action_items = [item for item in items if item.get("status") in action_statuses]
    skipped_items = [item for item in items if item.get("status") == "skipped"]
    failed_items = [item for item in items if item.get("status") == "failed"]

    counts: dict[str, int] = {}
    action_rows: list[tuple[str, str, str]] = []
    for item in action_items:
        bucket = item.get("category") or item["rule"]
        counts[bucket] = counts.get(bucket, 0) + 1
        action_rows.append((item["source"], item["destination"] or "-", item["rule"]))

    lines.append("")
    if action_rows:
        lines.append(f"{action_heading} ({len(action_rows)})")
        lines.extend(_format_table(("Source", "Destination", "Rule"), action_rows))
    else:
        lines.append(f"{action_heading} (0): {empty_action_msg}")

    lines.append("")
    if skipped_items:
        reason_counts: dict[str, int] = {}
        for item in skipped_items:
            reason = str(item.get("reason") or "Skipped")
            reason_counts[reason] = reason_counts.get(reason, 0) + 1
        lines.append(f"SKIPPED ({len(skipped_items)})")
        for reason, cnt in sorted(reason_counts.items(), key=lambda pair: (-pair[1], pair[0].lower())):
            lines.append(f"  {reason}: {cnt}")
        if show_skipped:
            lines.append("")
            lines.append(format_skipped_table(skipped_items))
        elif skip_hint:
            lines.append(skip_hint)
    else:
        lines.append("SKIPPED (0): None.")

    if failed_items:
        lines.append("")
        lines.append(f"FAILED ITEMS ({len(failed_items)})")
        failed_rows = [(item["source"], str(item.get("reason") or "Failed")) for item in failed_items]
        lines.extend(_format_table(("Path", "Reason"), failed_rows))

    lines.extend(["", "Summary by category:"])
    if counts:
        lines.extend(f"  {cat}: {cnt}" for cat, cnt in sorted(counts.items()))
    else:
        empty_summary = "No items moved or renamed." if applied else "No files scheduled to move."
        lines.append(f"  {empty_summary}")
    lines.append(f"  Skipped: {len(skipped_items)}")
    if failed_items:
        lines.append(f"  Failed: {len(failed_items)}")
    return "\n".join(lines)


def _resolve_apply_mode(planned: list[dict], mode: str | None) -> str:
    """Return the operation mode name, inferring from planned entries if omitted."""
    if mode:
        return mode
    if any(str(item.get("rule", "")).startswith("Rename:") or item.get("entry_type") == "folder" for item in planned):
        return "Batch rename"
    if any(str(item.get("rule", "")).startswith("Cluster:") for item in planned):
        return "Guided sort"
    return "Sort"


def _build_wal_summary(mode: str, entries: list[dict], pre_skipped: int = 0) -> dict[str, int]:
    """Build lightweight move and rename counts from WAL entries."""
    committed_files = sum(
        1 for e in entries if e.get("status") == "committed" and e.get("entry_type", "file") != "folder"
    )
    folder_renames = sum(
        1 for e in entries if e.get("status") == "committed" and e.get("entry_type") == "folder"
    )
    entry_skipped = sum(1 for e in entries if e.get("status") == "skipped")
    failed = sum(1 for e in entries if e.get("status") == "failed")
    return {
        "file_moves": 0 if mode == "Batch rename" else committed_files,
        "file_renames": committed_files if mode == "Batch rename" else 0,
        "folder_renames": folder_renames,
        "skipped": pre_skipped + entry_skipped,
        "failed": failed,
    }


def apply_plan(
    items: list[dict],
    targets: list[Path],
    rules_path: Path,
    log_dir: Path,
    mode: str | None = None,
) -> tuple[str | None, dict[str, int]]:
    """Execute planned moves or renames using write-ahead logging to log_dir."""
    planned = [item for item in items if item["status"] == "planned"]
    pre_skipped = sum(1 for item in items if item["status"] == "skipped")
    summary = {"committed": 0, "skipped": pre_skipped, "failed": 0}
    if not planned:
        return None, summary

    resolved_mode = _resolve_apply_mode(planned, mode)
    run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:8]}"
    log_path = log_dir / f"{run_id}.json"
    entries = [
        {
            "index": idx, "source": item["source"], "destination": item["destination"],
            "rule": item["rule"], "entry_type": item.get("entry_type", "file"),
            "status": "pending", "reason": "", "updated_at": utc_now_iso(),
        }
        for idx, item in enumerate(planned)
    ]
    log_payload = {
        "run_id": run_id,
        "created_at": utc_now_iso(),
        "mode": resolved_mode,
        "targets": [str(Path(t).resolve(strict=False)) for t in targets],
        "rules_path": str(rules_path),
        "status": "in_progress",
        "undone": False,
        "summary": _build_wal_summary(resolved_mode, entries, pre_skipped=pre_skipped),
        "entries": entries,
    }
    write_json_atomic(log_path, log_payload)

    for entry in entries:
        src, dest = Path(entry["source"]), Path(entry["destination"])
        is_folder = entry.get("entry_type") == "folder" or src.is_dir()
        if not src.exists():
            label = "Folder" if is_folder else "File"
            entry.update(status="skipped", reason=f"Source {label.lower()} disappeared before move", updated_at=utc_now_iso())
            summary["skipped"] += 1
            write_json_atomic(log_path, log_payload)
            continue
        locked = is_folder_locked(src) if is_folder else is_file_locked(src)
        if locked:
            label = "Folder" if is_folder else "File"
            entry.update(status="skipped", reason=f"{label} became locked before move", updated_at=utc_now_iso())
            summary["skipped"] += 1
            write_json_atomic(log_path, log_payload)
            continue
        if dest.exists() and _collision_key(dest) != _collision_key(src):
            dest = resolve_collision(dest, set(), same_source=src)
            entry.update(destination=str(dest), updated_at=utc_now_iso())
            write_json_atomic(log_path, log_payload)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            if is_folder:
                os.rename(str(src), str(dest))
            else:
                shutil.move(str(src), str(dest))
            entry["status"] = "committed"
            summary["committed"] += 1
        except PermissionError as exc:
            if is_folder or str(entry.get("rule", "")).startswith("Rename:"):
                label = "Folder" if is_folder else "File"
                entry["status"] = "skipped"
                entry["reason"] = f"{label} locked or permission denied: {exc}"
                summary["skipped"] += 1
            else:
                entry["status"] = "failed"
                entry["reason"] = str(exc)
                summary["failed"] += 1
        except OSError as exc:
            entry["status"] = "failed"
            entry["reason"] = str(exc)
            summary["failed"] += 1
        entry["updated_at"] = utc_now_iso()
        write_json_atomic(log_path, log_payload)

    log_payload["status"] = "completed_with_errors" if summary["failed"] else "completed"
    log_payload["completed_at"] = utc_now_iso()
    log_payload["summary"] = _build_wal_summary(resolved_mode, entries, pre_skipped=pre_skipped)
    write_json_atomic(log_path, log_payload)
    return run_id, summary


def _reconcile_apply_items(items: list[dict], log_dir: Path, run_id: str | None) -> list[dict]:
    """Merge pre-skipped plan items with final WAL entry outcomes for post-apply reporting."""
    if run_id is None:
        return [dict(item) for item in items]
    log_path = log_dir / f"{run_id}.json"
    try:
        payload = json.loads(log_path.read_text(encoding="utf-8"))
        entries = payload.get("entries", [])
    except (OSError, json.JSONDecodeError):
        entries = []

    by_index = {
        entry["index"]: entry
        for entry in entries
        if isinstance(entry, dict) and isinstance(entry.get("index"), int)
    }
    reconciled: list[dict] = []
    planned_idx = 0
    for item in items:
        if item.get("status") != "planned":
            reconciled.append(dict(item))
            continue
        entry = by_index.get(planned_idx)
        planned_idx += 1
        merged = dict(item)
        if entry is not None:
            merged["destination"] = entry.get("destination", merged.get("destination", ""))
            merged["status"] = entry.get("status", merged["status"])
            merged["reason"] = entry.get("reason", merged.get("reason", ""))
        reconciled.append(merged)
    return reconciled


def _select_log_file(log_dir: Path, run_id: str | None) -> Path:
    if not log_dir.exists():
        raise FileNotFoundError(f"No undo log directory found at {log_dir}")
    if run_id is not None:
        candidate = log_dir / f"{run_id}.json"
        if not candidate.exists():
            raise FileNotFoundError(f"Run log not found: {candidate}")
        return candidate
    for log_file in sorted(log_dir.glob("*.json"), reverse=True):
        payload = json.loads(log_file.read_text(encoding="utf-8"))
        if not (payload.get("undone") is True or payload.get("status") == "undone"):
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
        is_folder = entry.get("entry_type") == "folder" or dest.is_dir()
        if dest.exists():
            if _collision_key(src) == _collision_key(dest):
                restore_target = src
                note = ""
            elif src.exists():
                restore_target = resolve_collision(src, set(), same_source=dest)
                note = f"Original path occupied; restored as {restore_target.name}"
            else:
                restore_target = src
                note = ""
            try:
                restore_target.parent.mkdir(parents=True, exist_ok=True)
                if is_folder:
                    os.rename(str(dest), str(restore_target))
                else:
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

    if summary["failed"]:
        log_payload["status"] = "undo_partial"
        log_payload["undone"] = False
    else:
        log_payload["status"] = "undone"
        log_payload["undone"] = True
    log_payload["undone_at"] = utc_now_iso()
    write_json_atomic(log_path, log_payload)
    return resolved_id, summary


def _parse_wal_timestamp(payload: dict, log_path: Path | None = None) -> datetime | None:
    """Parse run timestamp from created_at, run_id, or log file mtime as UTC datetime."""
    raw_ts = str(payload.get("created_at", "")).strip()
    if raw_ts:
        try:
            dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    run_id = str(payload.get("run_id", "")).strip()
    match = re.match(r"^(\d{8}T\d{6})Z(?:_|$)", run_id)
    if match:
        try:
            return datetime.strptime(match.group(1), "%Y%m%dT%H%M%S").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    if log_path is not None:
        try:
            return datetime.fromtimestamp(log_path.stat().st_mtime, tz=timezone.utc)
        except OSError:
            pass
    return None


def format_relative_timestamp(dt: datetime | None, now: datetime | None = None) -> str:
    """Format a UTC or aware datetime as relative age plus readable local timestamp."""
    if dt is None:
        return "unknown time"
    dt_utc = dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    if now is None:
        now_utc = datetime.now(timezone.utc)
    else:
        now_utc = now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    seconds = max(0, int((now_utc - dt_utc).total_seconds()))
    if seconds < 60:
        rel = "just now"
    elif seconds < 3600:
        mins = seconds // 60
        rel = f"{mins} {'min' if mins == 1 else 'mins'} ago"
    elif seconds < 86400:
        hours = seconds // 3600
        rel = f"{hours} {'hour' if hours == 1 else 'hours'} ago"
    elif seconds < 86400 * 7:
        days = seconds // 86400
        rel = f"{days} {'day' if days == 1 else 'days'} ago"
    elif seconds < 86400 * 30:
        weeks = seconds // (86400 * 7)
        rel = f"{weeks} {'week' if weeks == 1 else 'weeks'} ago"
    elif seconds < 86400 * 365:
        months = max(1, seconds // (86400 * 30))
        rel = f"{months} {'month' if months == 1 else 'months'} ago"
    else:
        years = max(1, seconds // (86400 * 365))
        rel = f"{years} {'year' if years == 1 else 'years'} ago"
    local_str = dt_utc.astimezone().strftime("%d %b %Y, %H:%M")
    return f"{rel} ({local_str})"


def _infer_wal_targets(payload: dict, entries: list[dict]) -> list[str]:
    """Return target folder paths from metadata or infer them from WAL entries."""
    raw_targets = payload.get("targets")
    if isinstance(raw_targets, list):
        cleaned = [str(t) for t in raw_targets if str(t).strip()]
        if cleaned:
            return cleaned
    inferred: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        raw_src = str(entry.get("source", "")).strip()
        if not raw_src:
            continue
        parent = Path(raw_src).parent
        key = _collision_key(parent)
        if key not in seen:
            seen.add(key)
            inferred.append(str(parent))
    return inferred


def _infer_wal_mode(payload: dict, entries: list[dict]) -> str:
    """Return operation mode from metadata or infer it from legacy WAL entries."""
    explicit = str(payload.get("mode", "")).strip()
    if explicit:
        return explicit
    summary_meta = payload.get("summary")
    if isinstance(summary_meta, dict) and str(summary_meta.get("mode", "")).strip():
        return str(summary_meta["mode"]).strip()
    if any(
        str(e.get("rule", "")).startswith("Rename:")
        or e.get("entry_type") == "folder"
        or e.get("category") in {"File renames", "Folder renames"}
        for e in entries
    ):
        return "Batch rename"
    if any(str(e.get("rule", "")).startswith("Cluster:") for e in entries):
        return "Guided sort"
    return "Sort"


def _infer_wal_counts(payload: dict, entries: list[dict]) -> tuple[int, int]:
    """Return (file_count, folder_count) from summary metadata or WAL entries."""
    summary_meta = payload.get("summary")
    if isinstance(summary_meta, dict) and payload.get("status") != "in_progress":
        has_new_keys = any(
            k in summary_meta for k in ("file_moves", "file_renames", "folder_renames", "file_count", "folder_count")
        )
        if has_new_keys:
            if "file_moves" in summary_meta or "file_renames" in summary_meta:
                file_count = int(summary_meta.get("file_moves", 0)) + int(summary_meta.get("file_renames", 0))
            else:
                file_count = int(summary_meta.get("file_count", 0))
            folder_count = int(summary_meta.get("folder_renames", summary_meta.get("folder_count", 0)))
            return file_count, folder_count
    active_entries = [e for e in entries if e.get("status") in {"committed", "pending", "undone"}]
    folder_count = sum(
        1 for e in active_entries if e.get("entry_type") == "folder" or e.get("rule") == "Rename: Folder"
    )
    file_count = len(active_entries) - folder_count
    return file_count, folder_count


def _format_action_summary(mode: str, file_count: int, folder_count: int) -> str:
    """Format a concise human-readable action summary for a WAL run."""
    if mode == "Batch rename":
        parts: list[str] = []
        if file_count:
            parts.append(f"{file_count} {'file' if file_count == 1 else 'files'}")
        if folder_count:
            parts.append(f"{folder_count} {'folder' if folder_count == 1 else 'folders'}")
        if not parts:
            parts.append("0 items")
        return f"{mode} | {', '.join(parts)}"
    if folder_count > 0:
        return (
            f"{mode} | {file_count} {'file' if file_count == 1 else 'files'}, "
            f"{folder_count} {'folder' if folder_count == 1 else 'folders'}"
        )
    return f"{mode} | {file_count} {'file' if file_count == 1 else 'files'} moved"


def summarise_wal_run(
    payload: dict, log_path: Path | None = None, now: datetime | None = None
) -> dict:
    """Normalise new and legacy WAL payloads into display-ready run metadata."""
    entries = payload.get("entries", [])
    if not isinstance(entries, list):
        entries = []
    is_undone = payload.get("undone") is True or payload.get("status") == "undone"
    status_tag = "[Undone]" if is_undone else "[Active]"
    timestamp = _parse_wal_timestamp(payload, log_path)
    mode = _infer_wal_mode(payload, entries)
    file_count, folder_count = _infer_wal_counts(payload, entries)
    targets = _infer_wal_targets(payload, entries)
    return {
        "run_id": str(payload["run_id"]),
        "log_path": log_path,
        "payload": payload,
        "status": str(payload.get("status", "unknown")),
        "is_undone": is_undone,
        "status_tag": status_tag,
        "timestamp": timestamp,
        "time_display": format_relative_timestamp(timestamp, now=now),
        "mode": mode,
        "file_count": file_count,
        "folder_count": folder_count,
        "action_summary": _format_action_summary(mode, file_count, folder_count),
        "targets": targets,
        "targets_display": ", ".join(targets) if targets else "(unknown folder)",
    }


def load_wal_runs(log_dir: Path, now: datetime | None = None) -> list[dict]:
    """Load and summarise all valid WAL logs from log_dir sorted newest first."""
    if not log_dir.exists():
        return []
    runs: list[dict] = []
    for log_file in log_dir.glob("*.json"):
        try:
            payload = json.loads(log_file.read_text(encoding="utf-8"))
            if not isinstance(payload, dict) or "run_id" not in payload:
                continue
            runs.append(summarise_wal_run(payload, log_path=log_file, now=now))
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError):
            continue
    runs.sort(
        key=lambda r: (
            r["timestamp"].timestamp() if r["timestamp"] is not None else -1.0,
            r["log_path"].name if r["log_path"] is not None else r["run_id"],
        ),
        reverse=True,
    )
    return runs


def format_undo_list(runs: list[dict], limit: int = 10) -> str:
    """Format a clean numbered list of recent runs capped to limit."""
    shown = runs[:limit]
    omitted = max(0, len(runs) - len(shown))
    lines = ["Recent runs:"]
    for idx, run in enumerate(shown, start=1):
        lines.append(f"  {idx}. {run['status_tag']} {run['time_display']} | {run['action_summary']}")
        target_label = "Targets" if len(run["targets"]) > 1 else "Target"
        lines.append(f"     {target_label}: {run['targets_display']} (run {run['run_id']})")
    if omitted > 0:
        noun = "run" if omitted == 1 else "runs"
        lines.append(
            f"  Note: Showing the {limit} most recent runs ({omitted} older {noun} not shown; all logs preserved)."
        )
    return "\n".join(lines)


def build_undo_preview(log_payload: dict) -> list[dict]:
    """Return ordered list of items that would be restored for a logged run."""
    preview: list[dict] = []
    for entry in reversed(log_payload.get("entries", [])):
        if entry.get("status") not in {"committed", "pending"}:
            continue
        src = Path(entry["source"])
        dest = Path(entry["destination"])
        is_folder = entry.get("entry_type") == "folder" or dest.is_dir()
        kind = "Folder" if is_folder else "File"
        if dest.exists():
            state = "restore"
        elif src.exists():
            state = "already_in_place"
        else:
            state = "missing"
        preview.append({
            "kind": kind,
            "source": str(src),
            "destination": str(dest),
            "state": state,
        })
    return preview


def format_undo_preview(
    log_payload: dict,
    limit: int | None = None,
    dry_run_header: bool = False,
    now: datetime | None = None,
) -> str:
    """Format a rollback preview for interactive confirmation or CLI --dry-run."""
    run_info = summarise_wal_run(log_payload, now=now)
    preview = build_undo_preview(log_payload)
    lines: list[str] = []
    if dry_run_header:
        lines.append("DRY-RUN PREVIEW (no disk changes made)")
    lines.append(
        f"Items to restore for run {run_info['run_id']} "
        f"({run_info['status_tag']} {run_info['action_summary']} | {run_info['targets_display']}):"
    )
    if not preview:
        lines.append("  No restorable items found in this run.")
        return "\n".join(lines)

    shown = preview[:limit] if limit is not None else preview
    for item in shown:
        prefix = "[Folder] " if item["kind"] == "Folder" else ""
        if item["state"] == "already_in_place":
            suffix = " (already at source)"
        elif item["state"] == "missing":
            suffix = " (missing on disk)"
        else:
            suffix = ""
        lines.append(f"  - {prefix}{item['destination']} -> {item['source']}{suffix}")
    if limit is not None and len(preview) > limit:
        lines.append(f"  ... and {len(preview) - limit} more")
    return "\n".join(lines)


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
    kebab_case: bool = False,
) -> None:
    """Display the auto-scan dashboard and 6-option interactive menu."""
    ext_counts, planned, skipped = _summarise_loose_files(items)
    total_files = planned + skipped
    print("\n=== Sweep v3 Interactive Mode ===")
    print("Folder(s):")
    for target in targets:
        resolved = target.resolve(strict=False)
        marker = "" if resolved.exists() and resolved.is_dir() else " (not found)"
        print(f"  - {resolved}{marker}")
    for notice in notices:
        print(f"Notice: {notice}")

    print(f"Scan summary: {total_files} loose file(s) ({planned} ready to sort, {skipped} safely skipped)")
    top_exts = ext_counts[:6]
    breakdown = ", ".join(f"{ext}: {cnt}" for ext, cnt in top_exts) if top_exts else "none"
    if len(ext_counts) > 6:
        breakdown += f", +{len(ext_counts) - 6} more"
    print(f"Top extensions: {breakdown}")
    if cluster_count:
        print(f"Smart file groups spotted: {cluster_count}")

    kebab_state = "ON" if kebab_case else "OFF"
    naming_mode = "kebab-case: ON" if kebab_case else "Original names (kebab-case: OFF)"
    print(f"Naming mode: {naming_mode}")
    print("\nChoose an option:")
    print("  1. Guided sort (review groups, preview plan, then apply)")
    print("  2. Switch folder")
    print(f"  3. Toggle kebab-case naming (currently {kebab_state})")
    print("  4. Undo a previous run")
    print("  5. Batch rename files or folders (kebab-case)")
    print("  6. Exit")


def _interactive_undo(log_dir: Path) -> None:
    """List recent run logs by number, preview items, and undo the selected run."""
    if not log_dir.exists():
        print(f"No undo logs found in {log_dir}.")
        return
    runs = load_wal_runs(log_dir)
    if not runs:
        print("No undo logs available.")
        return

    capped = runs[:10]
    print("")
    print(format_undo_list(runs, limit=10))
    print("  0. Cancel")
    try:
        choice = input("Select a run number to undo: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nUndo cancelled.")
        return
    if choice in {"", "0"}:
        print("Undo cancelled.")
        return
    if not choice.isdigit() or not (1 <= int(choice) <= len(capped)):
        print("Invalid selection.")
        return

    selected = capped[int(choice) - 1]
    if selected["is_undone"]:
        print(f"Run {selected['run_id']} has already been undone.")
        return

    preview = build_undo_preview(selected["payload"])
    if not preview:
        print(f"Run {selected['run_id']} has no restorable items.")
        return

    print("")
    print(format_undo_preview(selected["payload"], limit=5, dry_run_header=False))
    try:
        confirm = input("Restore these items now? (y/n): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nUndo cancelled.")
        return
    if confirm not in {"y", "yes"}:
        print("Undo cancelled.")
        return

    undone_id, summary = undo_run(log_dir, selected["run_id"])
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


def _interactive_select_clusters(
    discovered: list[CandidateCluster],
    rules_path: Path,
) -> list[CandidateCluster] | None:
    """Step A of guided sort: let the user select smart groups or press Enter to skip."""
    if not discovered:
        return []

    print("\nSmart file groups (3+ similarly named files):")
    for idx, cluster in enumerate(discovered, start=1):
        samples = ", ".join(cluster.sample_names)
        print(
            f"  {idx}. Move {len(cluster.item_indices)} files in {cluster.target.name} "
            f"into '{cluster.label}'"
        )
        print(f"     Examples: {samples}")
    try:
        raw = input(
            "Select group numbers to include (e.g. 1 or 1,2, 'all', or press Enter to skip): "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nGuided sort cancelled.")
        return None
    if raw in {"", "0"}:
        return []

    selected: list[CandidateCluster] = []
    if raw == "all":
        selected = list(discovered)
    else:
        tokens = [part.strip() for part in raw.split(",") if part.strip()]
        seen_idx: set[int] = set()
        for tok in tokens:
            if not tok.isdigit() or not (1 <= int(tok) <= len(discovered)):
                print(f"Invalid selection: {tok}")
                return None
            num = int(tok)
            if num not in seen_idx:
                seen_idx.add(num)
                selected.append(discovered[num - 1])

    try:
        save_ans = input("Save selected group(s) to rules.json for future runs too? (y/n): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nSkipped saving to rules.json.")
        return selected
    if save_ans in {"y", "yes"}:
        try:
            saved = save_clusters_to_rules(rules_path, selected)
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            print(f"Unable to save rules to {rules_path}: {exc}")
            return selected
        if saved:
            print(f"Saved rule(s) to {rules_path}: {', '.join(saved)}")
        else:
            print("Selected group rule(s) already exist in rules.json.")
    return selected


def _interactive_confirm_apply(
    items: list[dict],
    action_noun: str,
    empty_planned_msg: str,
    cancel_msg: str,
) -> bool:
    """Confirm interactive apply, allowing the user to type 's' to inspect skipped paths."""
    planned_count = sum(1 for item in items if item.get("status") == "planned")
    skipped_items = [item for item in items if item.get("status") == "skipped"]

    if planned_count == 0:
        print(empty_planned_msg)
        if skipped_items:
            try:
                view_choice = input("Type 's' to view skipped items, or press Enter to return: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                print("")
                return False
            if view_choice in {"s", "show"}:
                print("")
                print(format_skipped_table(skipped_items))
        return False

    shown_skipped = False
    while True:
        prompt = (
            f"Apply these {action_noun} now? (y/n, or 's' to show skipped): "
            if skipped_items and not shown_skipped
            else f"Apply these {action_noun} now? (y/n): "
        )
        try:
            confirm = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            print(f"\n{cancel_msg}")
            return False
        if confirm in {"s", "show"}:
            print("")
            print(format_skipped_table(skipped_items))
            shown_skipped = True
            continue
        if confirm in {"y", "yes"}:
            return True
        print(cancel_msg)
        return False


def _interactive_guided_sort(
    items: list[dict],
    notices: list[str],
    discovered: list[CandidateCluster],
    targets: list[Path],
    rules_path: Path,
    log_dir: Path,
    kebab_case: bool,
) -> None:
    """Run the linear guided sort flow: groups -> preview -> confirm and apply."""
    selected_clusters = _interactive_select_clusters(discovered, rules_path)
    if selected_clusters is None:
        return
    if selected_clusters:
        apply_clusters_to_plan(items, selected_clusters, resolve_collision, kebab_case=kebab_case)

    print("")
    print(
        format_plan_report(
            items,
            notices,
            dry_run=True,
            skip_hint="Type 's' at the prompt to list every skipped path.",
        )
    )

    if not _interactive_confirm_apply(
        items,
        action_noun="moves",
        empty_planned_msg="No files scheduled to move.",
        cancel_msg="Move cancelled.",
    ):
        return

    run_id, summary = apply_plan(items, targets, rules_path, log_dir, mode="Guided sort")
    if run_id is None:
        print("No files moved.")
        return
    result_items = _reconcile_apply_items(items, log_dir, run_id)
    print("")
    print(format_plan_report(result_items, [], dry_run=False, applied=True, skip_hint=None))
    print("")
    print(
        f"Apply complete (run {run_id}): {summary['committed']} committed, "
        f"{summary['skipped']} skipped, {summary['failed']} failed."
    )
    print(f"Undo log saved to: {log_dir / f'{run_id}.json'}")


def _dedupe_paths(paths: list[Path]) -> list[Path]:
    """Return paths deduplicated case-insensitively while preserving order."""
    seen: set[str] = set()
    unique: list[Path] = []
    for path in paths:
        key = _collision_key(path.resolve(strict=False))
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def _interactive_pick_batch_targets(
    current_targets: list[Path], current_allow_temp: bool
) -> tuple[list[Path], bool] | None:
    """Prompt the user to pick one or more folders for batch renaming."""
    profile = user_profile_dir()
    current_label = ", ".join(str(p.resolve(strict=False)) for p in current_targets)
    print("\nBatch rename (kebab-case, in-place)")
    print("Select folder(s) to scan:")
    print(f"  1. Current target folder(s): {current_label}")
    print("  2. Downloads")
    print("  3. Desktop")
    print("  4. Documents")
    print("  5. All defaults (Downloads, Desktop, Documents)")
    print("  6. Custom folder path(s) (comma-separated)")
    print("  0. Cancel")
    try:
        raw_choice = input("Select option(s) (e.g. 1, 2,3, or 6): ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nBatch rename cancelled.")
        return None
    if raw_choice in {"", "0"}:
        print("Batch rename cancelled.")
        return None

    tokens = [part.strip() for part in raw_choice.split(",") if part.strip()]
    if tokens == ["6"]:
        try:
            raw_paths = input("Enter folder path(s) (comma-separated): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nBatch rename cancelled.")
            return None
        parts = [p.strip().strip('"') for p in raw_paths.split(",") if p.strip().strip('"')]
        if not parts:
            print("No paths entered.")
            return None
        chosen: list[Path] = []
        for raw_path in parts:
            candidate = Path(raw_path).resolve(strict=False)
            if not candidate.exists() or not candidate.is_dir():
                print(f"Folder not found: {candidate}")
                return None
            if is_system_path(candidate, allow_temp_subdir=True):
                print(f"Protected system folder cannot be targeted: {candidate}")
                return None
            chosen.append(candidate)
        return _dedupe_paths(chosen), True

    preset_map = {
        "1": current_targets,
        "2": [profile / "Downloads"],
        "3": [profile / "Desktop"],
        "4": [profile / "Documents"],
        "5": default_targets(),
    }
    selected: list[Path] = []
    selected_allow_temp = False
    for tok in tokens:
        if tok not in preset_map:
            print(f"Invalid selection: {tok}")
            return None
        if tok == "1" and current_allow_temp:
            selected_allow_temp = True
        selected.extend(preset_map[tok])
    return _dedupe_paths(selected), selected_allow_temp


def _interactive_batch_rename(
    current_targets: list[Path],
    current_allow_temp: bool,
    rules_path: Path,
    log_dir: Path,
) -> None:
    """Run the interactive batch rename flow: pick folders -> scope -> preview -> confirm."""
    picked = _interactive_pick_batch_targets(current_targets, current_allow_temp)
    if picked is None:
        return
    selected_targets, batch_allow_temp = picked

    print("\nSelect items to rename to kebab-case:")
    print("  a. Files only (top-level loose files, in place)")
    print("  b. Subfolders in root folder only (top-level subfolders)")
    print("  c. Folders and files inside them (top-level files, safe subfolders, and files inside them)")
    print("  0. Cancel")
    try:
        scope = input("Choose scope (a/b/c, or 0 to cancel): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("\nBatch rename cancelled.")
        return
    if scope in {"", "0"}:
        print("Batch rename cancelled.")
        return
    scope_map = {
        "a": (True, False),
        "b": (False, True),
        "c": (True, True),
    }
    if scope not in scope_map:
        print("Invalid selection.")
        return
    rename_files, rename_folders = scope_map[scope]

    items, notices = build_rename_plan(
        selected_targets,
        rename_files=rename_files,
        rename_folders=rename_folders,
        allow_temp_sandbox=batch_allow_temp,
    )
    print("")
    print(
        format_plan_report(
            items,
            notices,
            dry_run=True,
            empty_message="No eligible files or folders found.",
            skip_hint="Type 's' at the prompt to list every skipped path.",
        )
    )

    if not _interactive_confirm_apply(
        items,
        action_noun="renames",
        empty_planned_msg="No items scheduled to rename.",
        cancel_msg="Rename cancelled.",
    ):
        return

    run_id, summary = apply_plan(items, selected_targets, rules_path, log_dir, mode="Batch rename")
    if run_id is None:
        print("No items renamed.")
        return
    result_items = _reconcile_apply_items(items, log_dir, run_id)
    print("")
    print(
        format_plan_report(
            result_items,
            [],
            dry_run=False,
            empty_message="No eligible files or folders found.",
            applied=True,
            skip_hint=None,
        )
    )
    print("")
    print(
        f"Apply complete (run {run_id}): {summary['committed']} committed, "
        f"{summary['skipped']} skipped, {summary['failed']} failed."
    )
    print(f"Undo log saved to: {log_dir / f'{run_id}.json'}")


def run_interactive(
    targets: list[Path],
    rules_path: Path | None,
    log_dir: Path,
    allow_temp_sandbox: bool = False,
    kebab_case: bool = False,
) -> int:
    """Run the auto-scan dashboard and 6-option interactive terminal loop."""
    current_targets = list(targets)
    allow_temp = allow_temp_sandbox
    kebab_enabled = bool(kebab_case)
    effective_rules_path = rules_path if rules_path is not None else default_rules_path()
    while True:
        try:
            rules = load_rules(rules_path)
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
            print(f"Error loading rules from {rules_path}: {exc}", file=sys.stderr)
            return 1

        items, notices = build_plan(
            current_targets, rules, allow_temp_sandbox=allow_temp, kebab_case=kebab_enabled
        )
        discovered = discover_clusters(items, kebab_case=kebab_enabled)

        _print_interactive_header(
            current_targets, items, notices,
            cluster_count=len(discovered), kebab_case=kebab_enabled,
        )
        try:
            choice = input("Enter choice (1-6): ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting Sweep.")
            return 0

        if choice == "1":
            _interactive_guided_sort(
                items, notices, discovered, current_targets, effective_rules_path, log_dir, kebab_enabled
            )
        elif choice == "2":
            current_targets, allow_temp = _interactive_change_target(current_targets, allow_temp)
        elif choice == "3":
            kebab_enabled = not kebab_enabled
            print(f"Kebab-case renaming is now {'ON' if kebab_enabled else 'OFF'}.")
        elif choice == "4":
            _interactive_undo(log_dir)
        elif choice == "5":
            _interactive_batch_rename(current_targets, allow_temp, effective_rules_path, log_dir)
        elif choice == "6":
            print("Goodbye.")
            return 0
        else:
            print("Invalid choice. Please enter a number from 1 to 6.")


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for Sweep."""
    parser = argparse.ArgumentParser(prog="sweep", description="Safe, reversible Windows file organiser.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {get_version()}")
    parser.add_argument("--apply", action="store_true", help="Execute planned moves (default is dry-run).")
    parser.add_argument("--target", action="append", dest="targets", help="Target folder to scan (repeatable).")
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        help="Path to rules.json (defaults to bundled rules.json).",
    )
    parser.add_argument("--log-dir", type=Path, default=None, help="Override directory for undo logs.")
    parser.add_argument(
        "--kebab",
        action="store_true",
        help="Normalise destination filenames and auto-created category folders to lowercase kebab-case (opt-in).",
    )
    parser.add_argument(
        "--rename-only",
        action="store_true",
        help="Rename eligible loose files in place to lowercase kebab-case without sorting into folders.",
    )
    parser.add_argument(
        "--rename-folders",
        action="store_true",
        help="Opt-in: rename safe top-level subfolders (and files inside them when paired with --rename-only).",
    )
    parser.add_argument(
        "--show-skipped",
        action="store_true",
        help="Print a separate SKIPPED ITEMS table listing every skipped path and reason.",
    )

    subparsers = parser.add_subparsers(dest="command")
    undo_parser = subparsers.add_parser("undo", help="Reverse a previously applied run.")
    undo_parser.add_argument("--run", dest="run_id", default=None, help="Specific run ID to undo.")
    undo_parser.add_argument("--log-dir", type=Path, default=argparse.SUPPRESS, help="Override undo log directory.")
    undo_parser.add_argument(
        "--list",
        action="store_true",
        help="List recent logged runs without undoing.",
    )
    undo_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview the items that would be restored without modifying disk.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point for the Sweep CLI."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    raw_argv = sys.argv[1:] if argv is None else argv
    if _is_interactive_session(raw_argv):
        return run_interactive(default_targets(), None, default_log_dir())

    args = build_parser().parse_args(raw_argv)
    log_dir = args.log_dir if getattr(args, "log_dir", None) else default_log_dir()

    if args.command == "undo":
        if args.list:
            if not log_dir.exists():
                print(f"No undo logs found in {log_dir}.")
                return 0
            runs = load_wal_runs(log_dir)
            if not runs:
                print("No undo logs available.")
                return 0
            print(format_undo_list(runs, limit=10))
            return 0
        if args.dry_run:
            try:
                log_path = _select_log_file(log_dir, args.run_id)
                log_payload = json.loads(log_path.read_text(encoding="utf-8"))
            except (FileNotFoundError, json.JSONDecodeError, KeyError, OSError) as exc:
                print(f"Undo error: {exc}", file=sys.stderr)
                return 1
            print(format_undo_preview(log_payload, limit=None, dry_run_header=True))
            return 0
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

    if args.rename_only or args.rename_folders:
        items, notices = build_rename_plan(
            targets,
            rename_files=bool(args.rename_only),
            rename_folders=bool(args.rename_folders),
            allow_temp_sandbox=explicit_targets,
        )
        empty_message = "No eligible files or folders found."
        apply_mode = "Batch rename"
    else:
        try:
            rules = load_rules(args.rules)
        except (OSError, json.JSONDecodeError, KeyError, ValueError) as exc:
            print(f"Error loading rules from {args.rules}: {exc}", file=sys.stderr)
            return 1

        items, notices = build_plan(
            targets, rules, allow_temp_sandbox=explicit_targets, kebab_case=args.kebab
        )
        empty_message = "No loose top-level files found."
        apply_mode = "Sort"

    if not args.apply:
        print(
            format_plan_report(
                items,
                notices,
                dry_run=True,
                empty_message=empty_message,
                show_skipped=args.show_skipped,
            )
        )
        return 0

    effective_rules_path = args.rules if args.rules is not None else default_rules_path()
    run_id, summary = apply_plan(items, targets, effective_rules_path, log_dir, mode=apply_mode)
    result_items = _reconcile_apply_items(items, log_dir, run_id)
    print(
        format_plan_report(
            result_items,
            notices,
            dry_run=False,
            empty_message=empty_message,
            show_skipped=args.show_skipped,
            applied=True,
        )
    )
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
