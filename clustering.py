"""Filename-only tokenisation, noise filtering, and cluster discovery for Sweep."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import os
from pathlib import Path
import re
from typing import Callable, Collection

WINDOWS_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})
ILLEGAL_NTFS_CHARS = frozenset('<>:"/\\|?*')

STOPWORD_TOKENS = frozenset({
    "a", "an", "and", "as", "at", "by", "com", "d", "edu", "for", "from",
    "gov", "http", "https", "in", "info", "io", "is", "it", "net", "of",
    "on", "or", "org", "s", "the", "to", "with", "www",
})
MEDIA_RELEASE_TOKENS = frozenset({
    "480p", "720p", "1080p", "2160p", "4k", "aac", "ac3", "bdrip", "bluray",
    "dvdrip", "flac", "h264", "h265", "hdrip", "hdtv", "hevc", "mkv", "mp3",
    "mp4", "webrip", "x264", "x265",
})
VERSION_COPY_TOKENS = frozenset({
    "backup", "bak", "copy", "draft", "edited", "final", "new", "old", "rev",
    "temp", "tmp", "update", "updated",
})
GENERIC_DOC_CAPTURE_TOKENS = frozenset({
    "aud", "audio", "clip", "clips", "desktop", "doc", "docs", "document",
    "documents", "dsc", "file", "files", "idea", "ideas", "image", "images",
    "img", "note", "notes", "paper", "prompt", "prompts", "pxl", "recording",
    "scan", "scanned", "screen", "screenshot", "screenshots", "untitled",
    "vid", "video", "whatsapp",
})
MONTH_AND_TITLE_TOKENS = frozenset({
    "jan", "january", "feb", "february", "mar", "march", "apr", "april",
    "may", "jun", "june", "jul", "july", "aug", "august", "sep", "sept",
    "september", "oct", "october", "nov", "november", "dec", "december",
    "mr", "mrs", "ms", "dr",
})
NOISE_TOKENS = (
    STOPWORD_TOKENS
    | MEDIA_RELEASE_TOKENS
    | VERSION_COPY_TOKENS
    | GENERIC_DOC_CAPTURE_TOKENS
    | MONTH_AND_TITLE_TOKENS
)
FOLDER_NOISE_TOKENS = frozenset({"work", "misc", "folder", "folders", "stuff"})
FOLDER_PROJECT_MARKERS = frozenset({
    ".git", "package.json", "pyproject.toml", "requirements.txt", ".venv", "venv",
})
PROJECT_MARKER_EXTS = frozenset({".blend", ".aep", ".prproj"})
CLOUD_SYNC_FOLDER_NAMES = frozenset({
    "onedrive", "dropbox", "google drive", "googledrive", "iclouddrive", "icloud drive",
})
DEFAULT_FALLBACK_CATEGORIES = frozenset({
    "documents", "images", "video", "audio", "archives", "installers", "other",
})
_SYSTEM_FOLDER_NAMES = frozenset({
    "$recycle.bin", "system volume information", "appdata", "windows",
    "program files", "program files (x86)",
})

_EPISODE_RE = re.compile(r"^s\d{2}e\d{2}$", re.IGNORECASE)
_VERSION_RE = re.compile(r"^v\d+$", re.IGNORECASE)
_REV_RE = re.compile(r"^rev\d+$", re.IGNORECASE)
_ORDINAL_RE = re.compile(r"^\d+(?:st|nd|rd|th)$", re.IGNORECASE)
_TIME_MERIDIEM_RE = re.compile(r"^\d{1,2}(?:am|pm)$", re.IGNORECASE)


@dataclass(frozen=True)
class CandidateCluster:
    """Auto-discovered filename cluster scoped to one target folder."""

    target: Path
    label: str
    keywords: tuple[str, ...]
    item_indices: tuple[int, ...]
    sample_names: tuple[str, ...]


def validate_folder_name(name: str, field_name: str = "folder") -> str:
    """Validate and return a safe Windows/NTFS folder name."""
    if not isinstance(name, str) or not name:
        raise ValueError(f"Invalid {field_name} name: {name!r}")
    if name != name.strip(" ."):
        raise ValueError(f"Invalid {field_name} name (leading/trailing space or dot): {name!r}")
    if ".." in name:
        raise ValueError(f"Invalid {field_name} name (parent reference): {name!r}")
    if any(ord(ch) < 32 or ch in ILLEGAL_NTFS_CHARS for ch in name):
        raise ValueError(f"Invalid {field_name} name (illegal NTFS character): {name!r}")
    stem = name.split(".", 1)[0].upper()
    if stem in WINDOWS_RESERVED_NAMES:
        raise ValueError(f"Invalid {field_name} name (Windows reserved device name): {name!r}")
    return name


def normalise_kebab_stem(stem: str) -> str:
    """Return a lowercase kebab-case stem, or '' if empty or Windows-reserved."""
    cleaned = "".join(ch if ch.isalnum() else "-" for ch in stem.lower())
    normalised = re.sub(r"-+", "-", cleaned).strip("-")
    if not normalised or normalised.upper() in WINDOWS_RESERVED_NAMES:
        return ""
    return normalised


def normalise_kebab_filename(filename: str) -> str:
    """Normalise filename stem to kebab-case and lowercase its extension."""
    path = Path(filename)
    stem = normalise_kebab_stem(path.stem)
    if not stem:
        return filename
    return f"{stem}{path.suffix.lower()}"


def normalise_kebab_folder_name(name: str) -> str:
    """Normalise a folder name to kebab-case, or keep original if empty or reserved."""
    stem = normalise_kebab_stem(name)
    return stem if stem else name


def is_noise_token(token: str) -> bool:
    """Return True if a lowercase token is generic noise, numeric, or a tag."""
    low = token.lower()
    if len(low) < 2 or low.isdigit() or low in NOISE_TOKENS:
        return True
    return bool(
        _EPISODE_RE.match(low)
        or _VERSION_RE.match(low)
        or _REV_RE.match(low)
        or _ORDINAL_RE.match(low)
        or _TIME_MERIDIEM_RE.match(low)
    )


def tokenise_stem(stem: str) -> list[str]:
    """Split a filename stem on separators and letter/digit boundaries, dropping noise."""
    tokens: list[str] = []
    for chunk in re.findall(r"[A-Za-z0-9]+", stem):
        if is_noise_token(chunk):
            continue
        for subtok in re.findall(r"[A-Za-z]+|[0-9]+", chunk):
            if not is_noise_token(subtok):
                tokens.append(subtok.lower())
    return tokens


def is_cloud_sync_folder_name(name: str) -> bool:
    """Return True if folder name matches a known cloud-sync root folder."""
    low = name.strip().lower()
    return low in CLOUD_SYNC_FOLDER_NAMES or low.startswith("onedrive - ")


def detect_folder_project_marker(folder: Path) -> tuple[str | None, str | None]:
    """Inspect folder for project markers; return (marker_name, error_reason)."""
    try:
        entries = sorted(os.scandir(folder), key=lambda e: e.name.lower())
    except OSError as exc:
        return None, f"Unable to inspect folder: {exc}"
    for entry in entries:
        lower = entry.name.lower()
        if lower in FOLDER_PROJECT_MARKERS:
            return entry.name, None
        if entry.is_file(follow_symlinks=False) and Path(lower).suffix in PROJECT_MARKER_EXTS:
            return entry.name, None
    return None, None


def tokenise_folder_name(name: str) -> frozenset[str]:
    """Tokenise an existing folder name, dropping noise and vague folder tokens."""
    tokens = [tok for tok in tokenise_stem(name) if tok not in FOLDER_NOISE_TOKENS]
    unique = frozenset(tokens)
    if not unique:
        return frozenset()
    if len(unique) == 1 and len(next(iter(unique))) < 3:
        return frozenset()
    return unique


def build_existing_folder_index(
    target: Path,
    ignored_categories: Collection[str] | None = None,
    is_system_path_fn: Callable[[Path], bool] | None = None,
) -> list[tuple[str, frozenset[str]]]:
    """Scan target for safe, non-generic top-level subfolders eligible for matching."""
    ignored_set = (
        {str(cat).casefold() for cat in ignored_categories}
        if ignored_categories is not None
        else set(DEFAULT_FALLBACK_CATEGORIES)
    )
    try:
        entries = sorted(os.scandir(target), key=lambda e: e.name.lower())
    except OSError:
        return []

    candidates: list[tuple[str, frozenset[str]]] = []
    for entry in entries:
        if not entry.is_dir(follow_symlinks=False) or entry.is_symlink():
            continue
        name = entry.name
        lower = name.lower()
        if name.startswith(".") or name.startswith("~$"):
            continue
        if lower in _SYSTEM_FOLDER_NAMES or lower in {".venv", "venv"} or is_cloud_sync_folder_name(name):
            continue
        sub_path = Path(entry.path)
        if is_system_path_fn is not None and is_system_path_fn(sub_path):
            continue
        if name.casefold() in ignored_set:
            continue
        marker, inspect_err = detect_folder_project_marker(sub_path)
        if marker is not None or inspect_err is not None:
            continue
        folder_tokens = tokenise_folder_name(name)
        if not folder_tokens:
            continue
        candidates.append((name, folder_tokens))
    return candidates


def match_existing_folder(
    file_stem: str,
    candidates: list[tuple[str, frozenset[str]]],
) -> str | None:
    """Return the unique most-specific matching folder name, or None on miss or tie."""
    if not candidates:
        return None
    file_tokens = set(tokenise_stem(file_stem))
    if not file_tokens:
        return None
    matches = [(name, toks) for name, toks in candidates if toks.issubset(file_tokens)]
    if not matches:
        return None
    best_count = max(len(toks) for _, toks in matches)
    winners = [name for name, toks in matches if len(toks) == best_count]
    return winners[0] if len(winners) == 1 else None


def match_existing_folders(
    target: Path,
    filenames: Collection[str],
    ignored_categories: Collection[str] | None = None,
    is_system_path_fn: Callable[[Path], bool] | None = None,
) -> dict[str, str]:
    """Map eligible filenames in target to unique matching pre-existing subfolders."""
    candidates = build_existing_folder_index(
        target, ignored_categories=ignored_categories, is_system_path_fn=is_system_path_fn
    )
    if not candidates:
        return {}
    matched: dict[str, str] = {}
    for filename in filenames:
        folder_name = match_existing_folder(Path(filename).stem, candidates)
        if folder_name is not None:
            matched[filename] = folder_name
    return matched


def _format_cluster_label(tokens: tuple[str, ...], kebab_case: bool = False) -> str:
    """Format cluster tokens into Title Case, or kebab-case when enabled."""
    title_label = " ".join(tok.upper() if len(tok) <= 2 else tok.capitalize() for tok in tokens)
    if kebab_case:
        return normalise_kebab_folder_name(title_label)
    return title_label


_PROTECTED_RULE_PREFIXES = ("Title: ", "Existing folder: ")


def discover_clusters(
    items: list[dict],
    min_files: int = 3,
    max_samples: int = 3,
    kebab_case: bool = False,
) -> list[CandidateCluster]:
    """Discover per-target 1- or 2-token clusters from planned fallback items only."""
    by_target: dict[str, tuple[Path, list[tuple[int, str, list[str]]]]] = {}
    for idx, item in enumerate(items):
        if item.get("status") != "planned":
            continue
        if str(item.get("rule", "")).startswith(_PROTECTED_RULE_PREFIXES):
            continue
        src = Path(item["source"])
        tokens = tokenise_stem(src.stem)
        if not tokens:
            continue
        target = src.parent
        t_key = os.path.normcase(str(target)).casefold()
        if t_key not in by_target:
            by_target[t_key] = (target, [])
        by_target[t_key][1].append((idx, src.name, tokens))

    clusters: list[CandidateCluster] = []
    for target, entries in by_target.values():
        two_tok_groups: dict[tuple[str, str], list[tuple[int, str]]] = defaultdict(list)
        one_tok_groups: dict[tuple[str], list[tuple[int, str]]] = defaultdict(list)
        for idx, name, tokens in entries:
            one_tok_groups[(tokens[0],)].append((idx, name))
            if len(tokens) >= 2:
                two_tok_groups[(tokens[0], tokens[1])].append((idx, name))

        candidates: list[tuple[tuple[str, ...], list[tuple[int, str]]]] = []
        for kw_pair, group in two_tok_groups.items():
            if len(group) >= min_files:
                candidates.append((kw_pair, group))
        for kw_single, group in one_tok_groups.items():
            if len(group) >= min_files:
                candidates.append((kw_single, group))

        # Prefer larger groups; break ties by 2-token specificity so overlapping duplicates disappear.
        candidates.sort(key=lambda item: (-len(item[1]), -len(item[0]), item[0]))
        claimed_indices: set[int] = set()
        for kw_tuple, group in candidates:
            remaining = [(idx, name) for idx, name in group if idx not in claimed_indices]
            if len(remaining) < min_files:
                continue
            label = _format_cluster_label(kw_tuple, kebab_case=kebab_case)
            try:
                validate_folder_name(label, "cluster")
            except ValueError:
                continue
            claimed_indices.update(idx for idx, _ in remaining)
            clusters.append(
                CandidateCluster(
                    target=target,
                    label=label,
                    keywords=kw_tuple,
                    item_indices=tuple(idx for idx, _ in remaining),
                    sample_names=tuple(name for _, name in remaining[:max_samples]),
                )
            )

    clusters.sort(key=lambda c: (-len(c.item_indices), os.path.normcase(str(c.target)), c.label.casefold()))
    return clusters


def apply_clusters_to_plan(
    items: list[dict],
    approved_clusters: list[CandidateCluster],
    resolve_collision_fn: Callable[[Path, set[str]], Path],
    kebab_case: bool = False,
) -> list[dict]:
    """Apply approved clusters to planned items and recalculate all collisions."""
    if not approved_clusters:
        return items

    ordered = sorted(approved_clusters, key=lambda c: (-len(c.keywords), -len(c.item_indices)))
    assigned: dict[int, CandidateCluster] = {}
    for cluster in ordered:
        c_tkey = os.path.normcase(str(cluster.target)).casefold()
        for idx in cluster.item_indices:
            if idx in assigned or not (0 <= idx < len(items)):
                continue
            item = items[idx]
            if item.get("status") != "planned":
                continue
            if str(item.get("rule", "")).startswith(_PROTECTED_RULE_PREFIXES):
                continue
            if os.path.normcase(str(Path(item["source"]).parent)).casefold() != c_tkey:
                continue
            assigned[idx] = cluster

    for idx, cluster in assigned.items():
        folder_label = normalise_kebab_folder_name(cluster.label) if kebab_case else cluster.label
        items[idx]["category"] = folder_label
        items[idx]["rule"] = f"Cluster: {folder_label}"

    canonical_folders: dict[tuple[str, str], str] = {}
    reserved: set[str] = set()
    for item in items:
        if item.get("status") != "planned":
            continue
        src = Path(item["source"])
        target = src.parent
        t_key = os.path.normcase(str(target)).casefold()
        raw_cat = str(item.get("category") or "Other")
        is_existing_folder = str(item.get("rule", "")).startswith("Existing folder: ")
        if kebab_case and not is_existing_folder:
            raw_cat = normalise_kebab_folder_name(raw_cat)
        folder_key = (t_key, raw_cat.casefold())
        canonical_cat = canonical_folders.setdefault(folder_key, raw_cat)
        item["category"] = canonical_cat
        dest_name = normalise_kebab_filename(src.name) if kebab_case else src.name
        item["destination"] = str(resolve_collision_fn(target / canonical_cat / dest_name, reserved))
    return items
