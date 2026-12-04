"""Automated sandbox tests for Sweep v1."""

from __future__ import annotations

import contextlib
import errno
import importlib.resources
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from filesweep import clustering  # noqa: E402
from filesweep import sweep  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE_DIR = REPO_ROOT / "filesweep"
DEFAULT_RULES_PATH = PACKAGE_DIR / "rules.json"


def _make_old(path: Path, age_hours: float = 48.0, content: bytes = b"data") -> Path:
    """Create a file and backdate its mtime beyond the 24-hour exclusion window."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    old_ts = time.time() - (age_hours * 3600.0)
    os.utime(path, (old_ts, old_ts))
    return path


class TestSweepV1(unittest.TestCase):
    """Verify Sweep v1 safety constraints, sorting, logging, and undo recovery."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.target = self.root / "Downloads"
        self.target.mkdir(parents=True, exist_ok=True)
        self.log_dir = self.root / "sweep_logs"
        self.rules = sweep.load_rules(DEFAULT_RULES_PATH)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_dry_run_is_strictly_immutable(self) -> None:
        doc = _make_old(self.target / "report.pdf", content=b"pdf-bytes")
        img = _make_old(self.target / "photo.png", content=b"png-bytes")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            exit_code = sweep.main([
                "--target", str(self.target),
                "--rules", str(DEFAULT_RULES_PATH),
                "--log-dir", str(self.log_dir),
            ])

        output = buf.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn("DRY-RUN PREVIEW", output)
        self.assertIn("PLANNED CHANGES (2)", output)
        self.assertIn("Source", output)
        self.assertIn("Destination", output)
        self.assertIn("Rule", output)
        self.assertNotIn("Status", output)
        self.assertIn("SKIPPED (0): None.", output)
        self.assertIn("Documents: 1", output)
        self.assertIn("Images: 1", output)
        self.assertTrue(doc.exists())
        self.assertTrue(img.exists())
        self.assertFalse((self.target / "Documents").exists())
        self.assertFalse((self.target / "Images").exists())
        self.assertFalse(self.log_dir.exists())

    def test_top_level_only_never_recurses_or_moves_folders(self) -> None:
        subdir = self.target / "ProjectFolder"
        nested = _make_old(subdir / "nested.pdf", content=b"nested")
        loose = _make_old(self.target / "notes.txt", content=b"loose")

        exit_code = sweep.main([
            "--apply",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])

        self.assertEqual(exit_code, 0)
        self.assertTrue(subdir.is_dir())
        self.assertTrue(nested.exists())
        self.assertFalse(loose.exists())
        self.assertTrue((self.target / "Documents" / "notes.txt").exists())

    def test_default_categories_and_rule_ordering(self) -> None:
        files = {
            "a.pdf": "Documents",
            "page.html": "Documents",
            "index.htm": "Documents",
            "diagram.drawio": "Documents",
            "theme.thmx": "Documents",
            "b.jpg": "Images",
            "snap.jfif": "Images",
            "c.mp4": "Video",
            "captions.srt": "Video",
            "d.mp3": "Audio",
            "e.zip": "Archives",
            "f.msi": "Installers",
            "app.apk": "Installers",
            "bundle.apkm": "Installers",
            "pkg.whl": "Installers",
            "README": "Other",
            "unknown.xyz": "Other",
        }
        for name in files:
            _make_old(self.target / name)

        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        mapped = {Path(item["source"]).name: item["category"] for item in items}
        labels = {Path(item["source"]).name: item["rule"] for item in items}
        self.assertEqual(mapped, files)
        self.assertEqual(labels["a.pdf"], "Ext: Documents")

        custom_rules_path = self.root / "custom_rules.json"
        custom_rules_path.write_text(json.dumps({
            "rules": [
                {"category": "Invoices", "extensions": [".pdf"]},
                {"category": "Documents", "extensions": [".pdf", ".txt"]},
                {"category": "Other", "extensions": ["*"]},
            ]
        }), encoding="utf-8")
        custom_rules = sweep.load_rules(custom_rules_path)
        items_custom, _ = sweep.build_plan([self.target], custom_rules, allow_temp_sandbox=True)
        custom_mapped = {Path(item["source"]).name: item["category"] for item in items_custom}
        self.assertEqual(custom_mapped["a.pdf"], "Invoices")

    def test_collision_renaming_never_overwrites(self) -> None:
        docs_dir = self.target / "Documents"
        _make_old(docs_dir / "report.pdf", content=b"existing-0")
        _make_old(docs_dir / "report (1).pdf", content=b"existing-1")
        incoming = _make_old(self.target / "report.pdf", content=b"incoming")

        exit_code = sweep.main([
            "--apply",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])

        self.assertEqual(exit_code, 0)
        self.assertFalse(incoming.exists())
        self.assertEqual((docs_dir / "report.pdf").read_bytes(), b"existing-0")
        self.assertEqual((docs_dir / "report (1).pdf").read_bytes(), b"existing-1")
        self.assertEqual((docs_dir / "report (2).pdf").read_bytes(), b"incoming")

    def test_exclusions_shortcuts_partials_and_recent_files(self) -> None:
        recent = _make_old(self.target / "fresh.pdf", age_hours=2.0)
        old_enough = _make_old(self.target / "old.pdf", age_hours=25.0)
        lnk = _make_old(self.target / "App.lnk")
        url = _make_old(self.target / "Site.url")
        ini = _make_old(self.target / "desktop.ini")
        rdp = _make_old(self.target / "remote.rdp")
        key = _make_old(self.target / "private.key")
        pem = _make_old(self.target / "cert.pem")
        crdl = _make_old(self.target / "movie.crdownload")
        part = _make_old(self.target / "archive.part")
        tmp = _make_old(self.target / "installer.tmp")
        opdl = _make_old(self.target / "iso.opdownload")

        exit_code = sweep.main([
            "--apply",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])

        self.assertEqual(exit_code, 0)
        for kept in (recent, lnk, url, ini, rdp, key, pem, crdl, part, tmp, opdl):
            self.assertTrue(kept.exists(), f"Excluded file should remain untouched: {kept}")
        self.assertFalse(old_enough.exists())
        self.assertTrue((self.target / "Documents" / "old.pdf").exists())

    def test_system_paths_blocked(self) -> None:
        self.assertTrue(sweep.is_system_path(Path(r"C:\Windows\System32\cmd.exe")))
        self.assertTrue(sweep.is_system_path(Path(r"C:\Program Files\Tool\app.exe")))
        self.assertTrue(sweep.is_system_path(Path(r"C:\Program Files (x86)\Tool\app.exe")))
        self.assertTrue(sweep.is_system_path(Path(r"C:\Users\Alice\AppData\Local\data.txt")))
        self.assertTrue(sweep.is_system_path(Path(r"C:\Users\Alice\AppData\Roaming\cfg.txt")))
        self.assertTrue(sweep.is_system_path(Path(tempfile.gettempdir())))
        self.assertTrue(sweep.is_system_path(Path(r"C:\Windows\Temp\sandbox"), allow_temp_subdir=True))

    def test_locked_file_is_skipped_safely(self) -> None:
        locked = _make_old(self.target / "locked.txt", content=b"busy")
        unlocked = _make_old(self.target / "free.txt", content=b"ready")

        with open(locked, "rb"):
            exit_code = sweep.main([
                "--apply",
                "--target", str(self.target),
                "--rules", str(DEFAULT_RULES_PATH),
                "--log-dir", str(self.log_dir),
            ])

        self.assertEqual(exit_code, 0)
        self.assertTrue(locked.exists())
        self.assertFalse(unlocked.exists())
        self.assertTrue((self.target / "Documents" / "free.txt").exists())

    def test_onedrive_cloud_placeholder_is_skipped(self) -> None:
        cloud_recall = _make_old(self.target / "cloud_a.pdf")
        cloud_offline = _make_old(self.target / "cloud_b.pdf")
        local_file = _make_old(self.target / "local.pdf")

        def fake_attrs(path: Path) -> int:
            if path.name == "cloud_a.pdf":
                return sweep.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
            if path.name == "cloud_b.pdf":
                return sweep.FILE_ATTRIBUTE_OFFLINE
            return sweep.FILE_ATTRIBUTE_NORMAL

        with mock.patch.object(sweep, "get_file_attributes", side_effect=fake_attrs):
            items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)

        by_name = {Path(item["source"]).name: item for item in items}
        self.assertEqual(by_name["cloud_a.pdf"]["status"], "skipped")
        self.assertEqual(by_name["cloud_b.pdf"]["status"], "skipped")
        self.assertEqual(by_name["local.pdf"]["status"], "planned")

    def test_project_safe_mode_skips_sibling_assets(self) -> None:
        (self.target / ".git").mkdir()
        asset = _make_old(self.target / "diagram.png")

        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["status"], "skipped")
        self.assertIn("Project-safe mode", items[0]["reason"])
        self.assertTrue(asset.exists())

    def test_write_ahead_logging_and_undo_with_run_id(self) -> None:
        first = _make_old(self.target / "one.pdf", content=b"1")
        second = _make_old(self.target / "two.png", content=b"2")

        recorded_statuses_before_move: list[list[str]] = []
        real_move = shutil.move

        def spy_move(src: str, dst: str) -> str:
            logs = list(self.log_dir.glob("*.json"))
            self.assertEqual(len(logs), 1)
            payload = json.loads(logs[0].read_text(encoding="utf-8"))
            recorded_statuses_before_move.append([e["status"] for e in payload["entries"]])
            return real_move(src, dst)

        with mock.patch("filesweep.sweep.shutil.move", side_effect=spy_move):
            apply_code = sweep.main([
                "--apply",
                "--target", str(self.target),
                "--rules", str(DEFAULT_RULES_PATH),
                "--log-dir", str(self.log_dir),
            ])

        self.assertEqual(apply_code, 0)
        self.assertEqual(recorded_statuses_before_move[0], ["pending", "pending"])
        self.assertEqual(recorded_statuses_before_move[1], ["committed", "pending"])

        log_files = list(self.log_dir.glob("*.json"))
        self.assertEqual(len(log_files), 1)
        run_id = log_files[0].stem
        final_log = json.loads(log_files[0].read_text(encoding="utf-8"))
        self.assertEqual([e["status"] for e in final_log["entries"]], ["committed", "committed"])

        undo_code = sweep.main(["undo", "--run", run_id, "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertTrue(first.exists())
        self.assertTrue(second.exists())
        self.assertEqual(first.read_bytes(), b"1")
        self.assertEqual(second.read_bytes(), b"2")

    def test_undo_recovery_after_simulated_mid_run_crash(self) -> None:
        f1 = _make_old(self.target / "a.txt", content=b"alpha")
        f2 = _make_old(self.target / "b.txt", content=b"beta")
        f3 = _make_old(self.target / "c.txt", content=b"gamma")

        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        real_move = shutil.move
        move_calls = 0

        class SimulatedCrash(RuntimeError):
            pass

        def crashing_move(src: str, dst: str) -> str:
            nonlocal move_calls
            move_calls += 1
            result = real_move(src, dst)
            if move_calls == 2:
                # Crash after moving the 2nd file, before WAL updates 'pending' to 'committed'.
                raise SimulatedCrash("Power loss simulation")
            return result

        with mock.patch("filesweep.sweep.shutil.move", side_effect=crashing_move):
            with self.assertRaises(SimulatedCrash):
                sweep.apply_plan(items, [self.target], DEFAULT_RULES_PATH, self.log_dir)

        log_files = list(self.log_dir.glob("*.json"))
        self.assertEqual(len(log_files), 1)
        crashed_log = json.loads(log_files[0].read_text(encoding="utf-8"))
        self.assertEqual(crashed_log["status"], "in_progress")
        self.assertEqual([e["status"] for e in crashed_log["entries"]], ["committed", "pending", "pending"])

        # Simulate a new file appearing at f1's original path before undo runs.
        f1.write_bytes(b"new-user-file")

        undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)

        self.assertEqual(f1.read_bytes(), b"new-user-file")
        self.assertEqual((self.target / "a (1).txt").read_bytes(), b"alpha")
        self.assertEqual(f2.read_bytes(), b"beta")
        self.assertEqual(f3.read_bytes(), b"gamma")

    def test_cli_error_exit_codes_for_missing_target_or_log(self) -> None:
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            missing_target_code = sweep.main(["--target", str(self.root / "NonExistent")])
            missing_undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(missing_target_code, 1)
        self.assertEqual(missing_undo_code, 1)

    def test_cp1252_stdout_reconfigures_to_utf8_for_unicode_filenames(self) -> None:
        _make_old(self.target / "résumé_日本語_✓.pdf")
        raw_buffer = io.BytesIO()
        cp1252_stream = io.TextIOWrapper(raw_buffer, encoding="cp1252", errors="strict")

        with contextlib.redirect_stdout(cp1252_stream):
            exit_code = sweep.main([
                "--target", str(self.target),
                "--rules", str(DEFAULT_RULES_PATH),
                "--log-dir", str(self.log_dir),
            ])
        cp1252_stream.flush()
        decoded = raw_buffer.getvalue().decode("utf-8")

        self.assertEqual(exit_code, 0)
        self.assertIn("résumé_日本語_✓.pdf", decoded)

    def test_title_rules_precedence_and_boundary_matching(self) -> None:
        expected = {
            "uber_receipt_jan.pdf": ("Receipts", "Title: Receipts"),
            "Q4-Invoice (1).png": ("Receipts", "Title: Receipts"),
            "investor_deck_v3.pdf": ("Presentations", "Title: Presentations"),
            "workshop-slides.pdf": ("Presentations", "Title: Presentations"),
            "client_transcript.txt": ("Transcripts", "Title: Transcripts"),
            "system_dfd_v2.png": ("Diagrams", "Title: Diagrams"),
            "network-architecture.drawio": ("Diagrams", "Title: Diagrams"),
            "cabanca_spec.md": ("Projects", "Title: Projects"),
            "vccn-budget.xlsx": ("Projects", "Title: Projects"),
            "nocopo_release.zip": ("Projects", "Title: Projects"),
            # Boundary guards: partial words must fall through to extension rules.
            "slider_component.pdf": ("Documents", "Ext: Documents"),
            "backdeck.png": ("Images", "Ext: Images"),
            "handfd.txt": ("Documents", "Ext: Documents"),
            "unreceipted.txt": ("Documents", "Ext: Documents"),
        }
        for name in expected:
            _make_old(self.target / name)

        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        actual = {Path(item["source"]).name: (item["category"], item["rule"]) for item in items}
        self.assertEqual(actual, expected)

    def test_undo_reversal_of_title_sorted_files(self) -> None:
        receipt = _make_old(self.target / "acme_receipt.pdf", content=b"rec")
        diagram = _make_old(self.target / "auth_flowchart.png", content=b"dia")
        project = _make_old(self.target / "cabanca_plan.docx", content=b"prj")

        apply_code = sweep.main([
            "--apply",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(apply_code, 0)
        self.assertTrue((self.target / "Receipts" / "acme_receipt.pdf").exists())
        self.assertTrue((self.target / "Diagrams" / "auth_flowchart.png").exists())
        self.assertTrue((self.target / "Projects" / "cabanca_plan.docx").exists())

        undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertEqual(receipt.read_bytes(), b"rec")
        self.assertEqual(diagram.read_bytes(), b"dia")
        self.assertEqual(project.read_bytes(), b"prj")

    def test_interactive_menu_flow_via_mocked_stdin(self) -> None:
        alt_target = self.root / "Desktop"
        alt_target.mkdir()
        title_file = _make_old(alt_target / "march_invoice.pdf", content=b"inv")
        ext_file = _make_old(alt_target / "photo.png", content=b"pic")
        _make_old(alt_target / "ignored.lnk")
        _make_old(self.target / "initial.txt")

        # Part A: verify sweep.main([]) enters interactive mode when stdin is a TTY,
        # defaults kebab-case to OFF, switches to a custom sandbox folder (2 -> 5),
        # runs guided sort and cancels apply (1 -> no), runs guided sort and applies (1 -> yes),
        # undoes run 1 (4 -> 1 -> y), and exits (6).
        inputs = iter([
            "2", "5", str(alt_target),
            "1", "no",
            "1", "yes",
            "4", "1", "y",
            "6",
        ])
        out_buf = io.StringIO()
        with (
            mock.patch.object(sys.stdin, "isatty", return_value=True),
            mock.patch.object(sweep, "default_targets", return_value=[self.target]),
            mock.patch.object(sweep, "default_rules_path", return_value=DEFAULT_RULES_PATH),
            mock.patch.object(sweep, "default_log_dir", return_value=self.log_dir),
            mock.patch("builtins.input", side_effect=inputs) as mock_input,
            contextlib.redirect_stdout(out_buf),
        ):
            exit_code = sweep.main([])

        output = out_buf.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn("=== Sweep v3 Interactive Mode ===", output)
        self.assertIn("Naming mode: Original names (kebab-case: OFF)", output)
        self.assertIn("3. Toggle kebab-case naming (currently OFF)", output)
        self.assertNotIn("Naming mode: kebab-case: ON", output)
        self.assertIn("Top extensions: .lnk: 1, .pdf: 1, .png: 1", output)
        self.assertIn("Scan summary: 3 loose file(s) (2 ready to sort, 1 safely skipped)", output)
        self.assertIn("Title: Receipts", output)
        self.assertIn("Ext: Images", output)
        self.assertIn("Move cancelled.", output)
        self.assertIn("Apply complete (run ", output)
        self.assertTrue(any("Restore these items now? (y/n)" in str(call) for call in mock_input.call_args_list))
        self.assertIn("Undo complete for run ", output)
        self.assertEqual(title_file.read_bytes(), b"inv")
        self.assertEqual(ext_file.read_bytes(), b"pic")

        # Part B: verify initial extension breakdown when sandbox target is active at startup.
        buf_b = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["6"])),
            contextlib.redirect_stdout(buf_b),
        ):
            code_b = sweep.run_interactive(
                [self.target], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True
            )
        self.assertEqual(code_b, 0)
        self.assertIn("Top extensions: .txt: 1", buf_b.getvalue())
        self.assertIn("Naming mode: Original names (kebab-case: OFF)", buf_b.getvalue())

    def test_non_tty_no_flags_skips_interactive_menu(self) -> None:
        _make_old(self.target / "notes.txt")
        out_buf = io.StringIO()
        with (
            mock.patch.object(sys.stdin, "isatty", return_value=False),
            mock.patch.object(sweep, "default_targets", return_value=[self.target]),
            contextlib.redirect_stdout(out_buf),
        ):
            exit_code = sweep.main([])

        output = out_buf.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn("DRY-RUN PREVIEW", output)
        self.assertNotIn("Choose an option:", output)

    def test_folder_name_validation_rejects_reserved_and_illegal_ntfs_names(self) -> None:
        invalid_names = [
            "", "   ", ".", "..", "foo..bar", " leading", "trailing ", ".leadingdot",
            "trailingdot.", "bad<name", "bad>name", "bad:name", 'bad"name',
            "bad|name", "bad?name", "bad*name", "bad/name", "bad\\name",
            "ctrl\x01char", "CON", "prn", "Aux", "nul", "com1", "COM9", "lpt1", "LPT9",
            "con.bucket",
        ]
        for bad in invalid_names:
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                sweep._validate_folder_name(bad, "bucket")
        self.assertEqual(sweep._validate_folder_name("Cobalt Atlas", "bucket"), "Cobalt Atlas")

    def test_case_insensitive_collision_canonicalisation_on_ntfs(self) -> None:
        reserved: set[str] = set()
        first = sweep.resolve_collision(self.target / "Projects" / "plan.pdf", reserved)
        second = sweep.resolve_collision(self.target / "projects" / "PLAN.PDF", reserved)
        self.assertEqual(first, self.target / "Projects" / "plan.pdf")
        self.assertEqual(second.name, "PLAN (1).PDF")

        custom_rules_path = self.root / "case_rules.json"
        custom_rules_path.write_text(json.dumps({
            "title_rules": [
                {"bucket": "Acme", "keywords": ["alpha"]},
                {"bucket": "acme", "keywords": ["beta"]},
            ],
            "rules": [{"category": "Other", "extensions": ["*"]}],
        }), encoding="utf-8")
        _make_old(self.target / "alpha_doc.txt")
        _make_old(self.target / "beta_doc.txt")
        items, _ = sweep.build_plan([self.target], sweep.load_rules(custom_rules_path), allow_temp_sandbox=True)
        self.assertEqual([item["category"] for item in items], ["Acme", "Acme"])

    def test_clustering_noise_filtering_and_three_file_threshold(self) -> None:
        # Pure noise tokens and <3 occurrences must not produce clusters.
        noise_files = [
            "final_copy_v1_2026.pdf",
            "whatsapp_screenshot_v2_and_final.pdf",
            "document_notes_updated_copy_v3.pdf",
            "clip_480p_x265_hevc_webrip_s01e01.mkv",
            "clip_720p_x264_bluray_hdtv_s01e02.mkv",
            "clip_1080p_x265_hevc_final_s01e03.mkv",
            "paironly_a.txt",
            "paironly_b.txt",
            "uber_receipt_jan.pdf",
            "uber_receipt_feb.pdf",
            "uber_receipt_mar.pdf",
        ]
        for name in noise_files:
            _make_old(self.target / name)

        # Cross-target separation: 2 in target, 1 in second target must stay below 3.
        second_target = self.root / "Documents"
        _make_old(self.target / "crossbox_1.pdf")
        _make_old(self.target / "crossbox_2.pdf")
        _make_old(second_target / "crossbox_3.pdf")

        # Valid 2-token cluster (3 files) and 1-token cluster (3 files).
        for suffix in ("a.pdf", "b.docx", "c.txt"):
            _make_old(self.target / f"cobalt_atlas_v1_{suffix}")
            _make_old(self.target / f"final_orion_{suffix}")

        items, _ = sweep.build_plan([self.target, second_target], self.rules, allow_temp_sandbox=True)
        clusters = clustering.discover_clusters(items)
        labels = [(c.label, len(c.item_indices)) for c in clusters]
        self.assertEqual(labels, [("Cobalt Atlas", 3), ("Orion", 3)])

    def test_office_temp_files_always_skipped(self) -> None:
        office_doc = _make_old(self.target / "~$document.docx", age_hours=72.0)
        office_xls = _make_old(self.target / "~$budget.xlsx", age_hours=72.0)
        normal_doc = _make_old(self.target / "document.docx", age_hours=72.0)

        exit_code = sweep.main([
            "--apply",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(exit_code, 0)
        self.assertTrue(office_doc.exists())
        self.assertTrue(office_xls.exists())
        self.assertFalse(normal_doc.exists())
        self.assertTrue((self.target / "Documents" / "document.docx").exists())

    def test_clustering_deduplicates_overlaps_and_filters_months_and_titles(self) -> None:
        # Overlapping 1-token vs 2-token sets must keep only the single clearest group.
        for name in (
            "alpha_beta_one.pdf",
            "alpha_beta_two.pdf",
            "alpha_beta_three.pdf",
            "alpha_overview.pdf",
            "strategic_concept_a.docx",
            "strategic_concept_b.docx",
            "strategic_concept_c.docx",
            "jan_one.txt",
            "jan_two.txt",
            "jan_three.txt",
            "dec_one.txt",
            "dec_two.txt",
            "dec_three.txt",
            "mr_juliet.pdf",
            "mr_bravo.pdf",
            "mr_charlie.pdf",
            "mrs_delta.pdf",
            "mrs_echo.pdf",
            "mrs_foxtrot.pdf",
            "dr_golf.docx",
            "dr_hotel.docx",
            "dr_india.docx",
            "mr_sunday_1.docx",
            "mr_sunday_2.docx",
            "mr_sunday_3.docx",
        ):
            _make_old(self.target / name)

        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        clusters = clustering.discover_clusters(items)
        summary = [(c.label, len(c.item_indices)) for c in clusters]
        self.assertEqual(summary, [("Alpha", 4), ("Strategic Concept", 3), ("Sunday", 3)])

        all_indices = [idx for c in clusters for idx in c.item_indices]
        self.assertEqual(len(all_indices), len(set(all_indices)))

    def test_clustering_post_build_plan_safety_isolation(self) -> None:
        # <24h files, partials, and project-safe folders must never be clustered.
        for idx in range(3):
            _make_old(self.target / f"recent_topic_{idx}.pdf", age_hours=1.0)
            _make_old(self.target / f"partial_topic_{idx}.tmp", age_hours=48.0)

        project_dir = self.root / "ProjectRepo"
        (project_dir / ".git").mkdir(parents=True)
        for idx in range(3):
            _make_old(project_dir / f"repo_asset_{idx}.png", age_hours=48.0)

        items, _ = sweep.build_plan([self.target, project_dir], self.rules, allow_temp_sandbox=True)
        with mock.patch("builtins.open", side_effect=AssertionError("Must not open files")):
            clusters = clustering.discover_clusters(items)
        self.assertEqual(clusters, [])

    def test_cluster_approval_collision_recalculation_and_wal_undo(self) -> None:
        f1 = _make_old(self.target / "orion_spec.pdf", content=b"new-spec")
        f2 = _make_old(self.target / "orion_budget.xlsx", content=b"budget")
        f3 = _make_old(self.target / "orion_plan.txt", content=b"plan")

        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        clusters = clustering.discover_clusters(items)
        self.assertEqual([c.label for c in clusters], ["Orion"])

        # Simulate an existing file appearing in the destination cluster folder before apply.
        existing = _make_old(self.target / "Orion" / "orion_spec.pdf", content=b"existing")
        clustering.apply_clusters_to_plan(items, clusters, sweep.resolve_collision)
        by_src = {Path(item["source"]).name: item for item in items}
        self.assertEqual(by_src["orion_spec.pdf"]["rule"], "Cluster: Orion")
        self.assertEqual(Path(by_src["orion_spec.pdf"]["destination"]).name, "orion_spec (1).pdf")
        self.assertEqual(by_src["orion_budget.xlsx"]["category"], "Orion")

        run_id, summary = sweep.apply_plan(items, [self.target], DEFAULT_RULES_PATH, self.log_dir)
        self.assertIsNotNone(run_id)
        self.assertEqual(summary, {"committed": 3, "skipped": 0, "failed": 0})
        self.assertEqual(existing.read_bytes(), b"existing")
        self.assertEqual((self.target / "Orion" / "orion_spec (1).pdf").read_bytes(), b"new-spec")

        _, undo_summary = sweep.undo_run(self.log_dir, run_id)
        self.assertEqual(undo_summary["restored"], 3)
        self.assertEqual(f1.read_bytes(), b"new-spec")
        self.assertEqual(f2.read_bytes(), b"budget")
        self.assertEqual(f3.read_bytes(), b"plan")
        self.assertEqual(existing.read_bytes(), b"existing")

    def test_interactive_cluster_review_and_optional_rules_save(self) -> None:
        sandbox_rules = self.root / "rules.json"
        sandbox_rules.write_text(DEFAULT_RULES_PATH.read_text(encoding="utf-8"), encoding="utf-8")
        initial_rules_text = sandbox_rules.read_text(encoding="utf-8")

        f1 = _make_old(self.target / "cobalt_atlas_one.pdf", content=b"1")
        f2 = _make_old(self.target / "cobalt_atlas_two.docx", content=b"2")
        f3 = _make_old(self.target / "cobalt_atlas_three.txt", content=b"3")

        # Guided sort (1): select group 1, decline saving to rules.json ('n'), then apply ('yes'), exit ('6').
        out_a = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["1", "1", "n", "yes", "6"])),
            contextlib.redirect_stdout(out_a),
        ):
            code_a = sweep.run_interactive([self.target], sandbox_rules, self.log_dir, allow_temp_sandbox=True)

        self.assertEqual(code_a, 0)
        self.assertIn("Smart file groups spotted: 1", out_a.getvalue())
        self.assertIn("Move 3 files in Downloads into 'Cobalt Atlas'", out_a.getvalue())
        self.assertIn("Cluster: Cobalt Atlas", out_a.getvalue())
        self.assertEqual(sandbox_rules.read_text(encoding="utf-8"), initial_rules_text)
        self.assertTrue((self.target / "Cobalt Atlas" / "cobalt_atlas_one.pdf").exists())
        self.assertTrue((self.target / "Cobalt Atlas" / "cobalt_atlas_two.docx").exists())
        self.assertTrue((self.target / "Cobalt Atlas" / "cobalt_atlas_three.txt").exists())

        # Undo Part A, then in a fresh target without an existing 'Cobalt Atlas' folder,
        # test pressing Enter to skip groups (preview shows Ext rules, cancel with 'n'),
        # followed by selecting group 1 and saving it permanently to sandbox rules.json.
        sweep.undo_run(self.log_dir)
        self.assertTrue(f1.exists() and f2.exists() and f3.exists())

        part_b_dir = self.root / "PartB"
        _make_old(part_b_dir / "cobalt_atlas_one.pdf", content=b"1")
        _make_old(part_b_dir / "cobalt_atlas_two.docx", content=b"2")
        _make_old(part_b_dir / "cobalt_atlas_three.txt", content=b"3")
        out_b = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["1", "", "n", "1", "1", "yes", "n", "6"])),
            contextlib.redirect_stdout(out_b),
        ):
            code_b = sweep.run_interactive([part_b_dir], sandbox_rules, self.log_dir, allow_temp_sandbox=True)

        self.assertEqual(code_b, 0)
        self.assertIn("Ext: Documents", out_b.getvalue())
        self.assertIn("Saved rule(s) to", out_b.getvalue())
        saved_data = json.loads(sandbox_rules.read_text(encoding="utf-8"))
        self.assertTrue(
            any(r["bucket"] == "Cobalt Atlas" and r["keywords"] == ["cobalt atlas"] for r in saved_data["title_rules"])
        )
        # Verify saved multi-word title_rule matches future hyphen/underscore variants.
        _make_old(part_b_dir / "cobalt-atlas-four.pdf")
        new_items, _ = sweep.build_plan([part_b_dir], sweep.load_rules(sandbox_rules), allow_temp_sandbox=True)
        by_name = {Path(i["source"]).name: i for i in new_items}
        self.assertEqual(by_name["cobalt-atlas-four.pdf"]["rule"], "Title: Cobalt Atlas")

    def test_interactive_helpers_handle_eof_cleanly(self) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        (self.log_dir / "20260101T000000Z_abc12345.json").write_text(
            json.dumps({"run_id": "20260101T000000Z_abc12345", "status": "completed", "entries": []}),
            encoding="utf-8",
        )
        cluster = clustering.CandidateCluster(
            target=self.target,
            label="Test",
            keywords=("test",),
            item_indices=(0,),
            sample_names=("test_1.txt",),
        )
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with mock.patch("builtins.input", side_effect=EOFError):
                sweep._interactive_undo(self.log_dir)
                t_res, a_res = sweep._interactive_change_target([self.target], True)
                sel_res = sweep._interactive_select_clusters([cluster], DEFAULT_RULES_PATH)
            with mock.patch("builtins.input", side_effect=KeyboardInterrupt):
                sweep._interactive_undo(self.log_dir)
        self.assertEqual((t_res, a_res), ([self.target], True))
        self.assertIsNone(sel_res)
        self.assertIn("Undo cancelled.", out.getvalue())
        self.assertIn("Target change cancelled.", out.getvalue())
        self.assertIn("Guided sort cancelled.", out.getvalue())

    def test_kebab_case_normalisation_and_opt_in_default_off(self) -> None:
        self.assertEqual(sweep.normalise_kebab_stem("My_Report 2026 (Final)!"), "my-report-2026-final")
        self.assertEqual(sweep.normalise_kebab_stem("  ___Hello---World___  "), "hello-world")
        self.assertEqual(
            sweep.normalise_kebab_filename("Q4_Budget Summary (Draft)!.PDF"),
            "q4-budget-summary-draft.pdf",
        )

        # Opt-in default OFF: without --kebab, original mixed-case filename is preserved.
        mixed = _make_old(self.target / "My_Report 2026!.PDF", content=b"mixed")
        items_default, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        self.assertEqual(Path(items_default[0]["destination"]).name, "My_Report 2026!.PDF")
        self.assertTrue(mixed.exists())

    def test_kebab_case_empty_and_reserved_stem_fallback(self) -> None:
        for invalid_stem in ("---", "___!@#", "✓✓✓", "CON", "prn", "Aux", "NUL", "com1", "COM9", "lpt1", "LPT9", "__con__"):
            self.assertEqual(sweep.normalise_kebab_stem(invalid_stem), "", msg=invalid_stem)

        for original in ("---.TXT", "___!.PDF", "✓✓✓.PNG", "__CON__.PDF", "_aux_.TXT", "LPT1.DOCX"):
            self.assertEqual(sweep.normalise_kebab_filename(original), original)

        _make_old(self.target / "---.TXT", content=b"dash")
        _make_old(self.target / "__CON__.PDF", content=b"con")
        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True, kebab_case=True)
        dest_names = {Path(i["source"]).name: Path(i["destination"]).name for i in items}
        self.assertEqual(dest_names["---.TXT"], "---.TXT")
        self.assertEqual(dest_names["__CON__.PDF"], "__CON__.PDF")

    def test_kebab_case_collision_after_normalisation_and_clusters(self) -> None:
        _make_old(self.target / "Project_Plan.PDF", content=b"first")
        _make_old(self.target / "Project Plan!.pdf", content=b"second")

        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True, kebab_case=True)
        dest_names = sorted(Path(i["destination"]).name for i in items)
        self.assertEqual(dest_names, ["project-plan (1).pdf", "project-plan.pdf"])

        # Verify apply_clusters_to_plan also normalises before resolve_collision.
        cluster_dir = self.root / "ClusterBox"
        _make_old(cluster_dir / "Orion Spec.PDF", content=b"c1")
        _make_old(cluster_dir / "orion_spec!.pdf", content=b"c2")
        _make_old(cluster_dir / "Orion Notes_2026.TXT", content=b"c3")

        c_items, _ = sweep.build_plan([cluster_dir], self.rules, allow_temp_sandbox=True, kebab_case=True)
        clusters = clustering.discover_clusters(c_items, kebab_case=True)
        self.assertEqual([c.label for c in clusters], ["orion"])
        clustering.apply_clusters_to_plan(c_items, clusters, sweep.resolve_collision, kebab_case=True)
        c_dests = sorted(Path(i["destination"]).relative_to(cluster_dir).as_posix() for i in c_items)
        self.assertEqual(
            c_dests,
            ["orion/orion-notes-2026.txt", "orion/orion-spec (1).pdf", "orion/orion-spec.pdf"],
        )

    def test_kebab_case_cli_apply_and_full_wal_undo(self) -> None:
        inv = _make_old(self.target / "My_Invoice 2026!.PDF", content=b"invoice-bytes")
        pic = _make_old(self.target / "Holiday_Photo 01.JPG", content=b"photo-bytes")

        apply_code = sweep.main([
            "--apply", "--kebab",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(apply_code, 0)
        self.assertFalse(inv.exists())
        self.assertFalse(pic.exists())
        self.assertEqual(sorted(p.name for p in self.target.iterdir()), ["images", "receipts"])
        self.assertEqual((self.target / "receipts" / "my-invoice-2026.pdf").read_bytes(), b"invoice-bytes")
        self.assertEqual((self.target / "images" / "holiday-photo-01.jpg").read_bytes(), b"photo-bytes")

        undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertTrue(inv.exists())
        self.assertTrue(pic.exists())
        self.assertEqual(inv.read_bytes(), b"invoice-bytes")
        self.assertEqual(pic.read_bytes(), b"photo-bytes")

    def test_interactive_kebab_toggle_off_by_default_and_on(self) -> None:
        src = _make_old(self.target / "Meeting_Notes 2026!.TXT", content=b"notes")
        out = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["3", "1", "yes", "6"])),
            contextlib.redirect_stdout(out),
        ):
            code = sweep.run_interactive([self.target], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True)

        text = out.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("Naming mode: Original names (kebab-case: OFF)", text)
        self.assertIn("3. Toggle kebab-case naming (currently OFF)", text)
        self.assertIn("Kebab-case renaming is now ON.", text)
        self.assertIn("Naming mode: kebab-case: ON", text)
        self.assertIn("3. Toggle kebab-case naming (currently ON)", text)
        self.assertIn("meeting-notes-2026.txt", text)
        self.assertFalse(src.exists())
        self.assertEqual([p.name for p in self.target.iterdir()], ["documents"])
        self.assertEqual((self.target / "documents" / "meeting-notes-2026.txt").read_bytes(), b"notes")

    def test_kebab_case_category_and_cluster_folders_ntfs_reuse_and_fallbacks(self) -> None:
        # 1. Default OFF keeps Title Case for category and cluster folders.
        off_dir = self.root / "KebabOffBox"
        for name in ("Chama_Report_Q1.pdf", "Chama_Report_Q2.pdf", "Chama_Report_Q3.pdf", "plain_note.txt"):
            _make_old(off_dir / name, content=b"off")

        off_items, _ = sweep.build_plan([off_dir], self.rules, allow_temp_sandbox=True, kebab_case=False)
        off_clusters = clustering.discover_clusters(off_items, kebab_case=False)
        self.assertEqual([c.label for c in off_clusters], ["Chama Report"])
        clustering.apply_clusters_to_plan(off_items, off_clusters, sweep.resolve_collision, kebab_case=False)
        off_cats = sorted({i["category"] for i in off_items})
        self.assertEqual(off_cats, ["Chama Report", "Documents"])

        # 2. Kebab-case ON formats both category and cluster folders in kebab-case,
        #    even when apply_clusters_to_plan receives Title Case clusters.
        on_dir = self.root / "KebabOnBox"
        for name in ("Chama_Report_Q1.pdf", "Chama_Report_Q2.pdf", "Chama_Report_Q3.pdf", "Plain_Note.TXT"):
            _make_old(on_dir / name, content=b"on")

        on_items, _ = sweep.build_plan([on_dir], self.rules, allow_temp_sandbox=True, kebab_case=True)
        on_clusters = clustering.discover_clusters(on_items, kebab_case=True)
        self.assertEqual([c.label for c in on_clusters], ["chama-report"])
        clustering.apply_clusters_to_plan(on_items, list(on_clusters), sweep.resolve_collision, kebab_case=True)
        self.assertEqual(sorted({i["category"] for i in on_items}), ["chama-report", "documents"])

        # Also verify apply_clusters_to_plan normalises Title Case CandidateCluster labels when kebab_case=True.
        title_clusters = clustering.discover_clusters(on_items, kebab_case=False)
        self.assertEqual([c.label for c in title_clusters], ["Chama Report"])
        clustering.apply_clusters_to_plan(on_items, title_clusters, sweep.resolve_collision, kebab_case=True)
        on_dests = sorted(Path(i["destination"]).relative_to(on_dir).as_posix() for i in on_items)
        self.assertEqual(
            on_dests,
            [
                "chama-report/chama-report-q1.pdf",
                "chama-report/chama-report-q2.pdf",
                "chama-report/chama-report-q3.pdf",
                "documents/plain-note.txt",
            ],
        )
        run_id, summary = sweep.apply_plan(on_items, [on_dir], DEFAULT_RULES_PATH, self.log_dir)
        self.assertIsNotNone(run_id)
        self.assertEqual(summary["committed"], 4)
        self.assertEqual(sorted(p.name for p in on_dir.iterdir()), ["chama-report", "documents"])

        # 3. Interactive mode with kebab-case ON shows and creates kebab-case cluster folder.
        inter_dir = self.root / "KebabInteractiveBox"
        for name in ("Chama Report One.pdf", "Chama Report Two.pdf", "Chama Report Three.pdf"):
            _make_old(inter_dir / name, content=b"int")
        inter_out = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["3", "1", "1", "n", "yes", "6"])),
            contextlib.redirect_stdout(inter_out),
        ):
            code = sweep.run_interactive([inter_dir], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True)
        self.assertEqual(code, 0)
        self.assertIn("into 'chama-report'", inter_out.getvalue())
        self.assertEqual([p.name for p in inter_dir.iterdir()], ["chama-report"])

        # 4. Existing NTFS "Documents" folder is reused safely without collisions.
        reuse_dir = self.root / "NtfsReuseBox"
        existing_docs = reuse_dir / "Documents"
        _make_old(existing_docs / "report.pdf", content=b"existing-doc")
        incoming_doc = _make_old(reuse_dir / "Report.PDF", content=b"incoming-doc")
        incoming_note = _make_old(reuse_dir / "My_Note.TXT", content=b"note-doc")
        reuse_code = sweep.main([
            "--apply", "--kebab",
            "--target", str(reuse_dir),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(reuse_code, 0)
        self.assertFalse(incoming_doc.exists())
        self.assertFalse(incoming_note.exists())
        self.assertEqual([p.name for p in reuse_dir.iterdir()], ["Documents"])
        self.assertEqual((existing_docs / "report.pdf").read_bytes(), b"existing-doc")
        self.assertEqual((existing_docs / "report (1).pdf").read_bytes(), b"incoming-doc")
        self.assertEqual((existing_docs / "my-note.txt").read_bytes(), b"note-doc")

        # 5. Folder-name fallbacks preserve original when empty or Windows-reserved.
        for fallback_name in ("---", "✓✓✓", "CON", "prn", "LPT1", "__aux__"):
            self.assertEqual(clustering.normalise_kebab_folder_name(fallback_name), fallback_name)

    def test_default_rules_path_resolves_across_working_directories(self) -> None:
        _make_old(self.target / "acme_receipt.pdf")
        old_cwd = Path.cwd()
        buf = io.StringIO()
        try:
            os.chdir(self.root)
            self.assertEqual(sweep.default_rules_path(), DEFAULT_RULES_PATH.resolve())
            with contextlib.redirect_stdout(buf):
                code = sweep.main(["--target", str(self.target), "--log-dir", str(self.log_dir)])
        finally:
            os.chdir(old_cwd)
        self.assertEqual(code, 0)
        self.assertIn("Title: Receipts", buf.getvalue())

    def test_bundled_rules_load_via_importlib_resources_without_rules_flag(self) -> None:
        _make_old(self.target / "acme_receipt.pdf")
        _make_old(self.target / "snapshot.png")
        real_files = importlib.resources.files
        buf = io.StringIO()
        old_cwd = Path.cwd()
        try:
            os.chdir(self.root)
            with (
                mock.patch("importlib.resources.files", wraps=real_files) as mock_files,
                contextlib.redirect_stdout(buf),
            ):
                code = sweep.main(["--target", str(self.target), "--log-dir", str(self.log_dir)])
        finally:
            os.chdir(old_cwd)
        self.assertEqual(code, 0)
        mock_files.assert_called_once_with("filesweep")
        self.assertIn("Title: Receipts", buf.getvalue())
        self.assertIn("Ext: Images", buf.getvalue())

    def test_embedded_default_rules_fallback_when_rules_json_unavailable(self) -> None:
        bundled_json = json.loads(DEFAULT_RULES_PATH.read_text(encoding="utf-8"))
        self.assertEqual(sweep.DEFAULT_RULES_DATA, bundled_json)

        _make_old(self.target / "acme_receipt.pdf")
        _make_old(self.target / "snapshot.png")
        buf = io.StringIO()
        with (
            mock.patch(
                "importlib.resources.files",
                side_effect=FileNotFoundError(errno.ENOENT, "No such file or directory", "rules.json"),
            ),
            contextlib.redirect_stdout(buf),
        ):
            code = sweep.main(["--target", str(self.target), "--log-dir", str(self.log_dir)])
        self.assertEqual(code, 0)
        self.assertIn("Title: Receipts", buf.getvalue())
        self.assertIn("Ext: Images", buf.getvalue())

        missing_rules = self.root / "missing_rules.json"
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            err_code = sweep.main([
                "--target", str(self.target),
                "--rules", str(missing_rules),
                "--log-dir", str(self.log_dir),
            ])
        self.assertEqual(err_code, 1)
        self.assertIn("Error loading rules from", err_buf.getvalue())

    def test_rename_only_multi_folder_dry_run_apply_and_undo(self) -> None:
        folder_a = self.root / "BatchA"
        folder_b = self.root / "BatchB"
        f_a1 = _make_old(folder_a / "Q4_Report (Final)!.PDF", content=b"report")
        f_a2 = _make_old(folder_a / "Case-Only.txt", content=b"case")
        f_a_skip_lnk = _make_old(folder_a / "Shortcut.lnk", content=b"lnk")
        f_a_skip_recent = _make_old(folder_a / "Fresh_Note.txt", age_hours=1.0, content=b"fresh")
        f_a_reserved = _make_old(folder_a / "__CON__.txt", content=b"con")
        f_a_empty = _make_old(folder_a / "---.txt", content=b"dash")
        f_b1 = _make_old(folder_b / "Vacation Photo 01.JPG", content=b"pic")
        f_b_already = _make_old(folder_b / "already-kebab.md", content=b"md")

        # Dry-run by default: preview only, zero disk changes.
        dry_buf = io.StringIO()
        with contextlib.redirect_stdout(dry_buf):
            dry_code = sweep.main([
                "--rename-only",
                "--target", str(folder_a),
                "--target", str(folder_b),
                "--log-dir", str(self.log_dir),
            ])
        self.assertEqual(dry_code, 0)
        self.assertIn("DRY-RUN PREVIEW", dry_buf.getvalue())
        self.assertIn("q4-report-final.pdf", dry_buf.getvalue())
        self.assertIn("vacation-photo-01.jpg", dry_buf.getvalue())
        self.assertTrue(f_a1.exists() and f_b1.exists())
        self.assertFalse(self.log_dir.exists())

        # Apply: files renamed in place without creating category folders.
        apply_code = sweep.main([
            "--rename-only", "--apply",
            "--target", str(folder_a),
            "--target", str(folder_b),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(apply_code, 0)
        self.assertFalse((folder_a / "Documents").exists())
        self.assertFalse((folder_b / "Images").exists())
        self.assertEqual((folder_a / "q4-report-final.pdf").read_bytes(), b"report")
        self.assertIn("case-only.txt", [p.name for p in folder_a.iterdir()])
        self.assertEqual((folder_b / "vacation-photo-01.jpg").read_bytes(), b"pic")
        self.assertTrue(f_a_skip_lnk.exists())
        self.assertTrue(f_a_skip_recent.exists())
        self.assertTrue(f_a_reserved.exists())
        self.assertTrue(f_a_empty.exists())
        self.assertTrue(f_b_already.exists())

        # Undo restores original filenames cleanly, including case-only rename.
        undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertIn("Q4_Report (Final)!.PDF", [p.name for p in folder_a.iterdir()])
        self.assertIn("Case-Only.txt", [p.name for p in folder_a.iterdir()])
        self.assertIn("Vacation Photo 01.JPG", [p.name for p in folder_b.iterdir()])
        self.assertEqual(f_a1.read_bytes(), b"report")
        self.assertEqual(f_a2.read_bytes(), b"case")
        self.assertEqual(f_b1.read_bytes(), b"pic")

    def test_rename_folders_safety_guards_and_collision_numbering(self) -> None:
        sub_normal = self.target / "My Photos 2026!"
        sub_normal.mkdir()
        inner_file = _make_old(sub_normal / "Inner_Pic.JPG", content=b"pic")
        sub_nested = sub_normal / "Nested Subfolder"
        sub_nested.mkdir()

        # Colliding folders and pre-existing kebab folder.
        (self.target / "my-notes").mkdir()
        (self.target / "My Notes").mkdir()
        (self.target / "My_Notes!").mkdir()

        # Empty/reserved folder names stay untouched.
        (self.target / "---").mkdir()
        (self.target / "__CON__").mkdir()

        # Dot/hidden folders and folders containing project markers must be skipped.
        dot_dir = self.target / ".Secret Folder"
        dot_dir.mkdir()
        markers = {
            "Repo_Git": (".git", True),
            "Node_App": ("package.json", False),
            "Py_Pkg": ("pyproject.toml", False),
            "Py_Reqs": ("requirements.txt", False),
            "Py_DotVenv": (".venv", True),
            "Py_Venv": ("venv", True),
        }
        protected_dirs: list[Path] = [dot_dir]
        for folder_name, (marker_name, is_dir) in markers.items():
            d = self.target / folder_name
            d.mkdir()
            marker_path = d / marker_name
            if is_dir:
                marker_path.mkdir()
            else:
                marker_path.write_text("marker", encoding="utf-8")
            protected_dirs.append(d)

        # Standalone --rename-folders renames safe top-level subfolders only.
        apply_code = sweep.main([
            "--rename-folders", "--apply",
            "--target", str(self.target),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(apply_code, 0)

        renamed_sub = self.target / "my-photos-2026"
        self.assertTrue(renamed_sub.is_dir())
        self.assertFalse(sub_normal.exists())
        # Inner file and nested subfolder inside renamed folder stay untouched.
        self.assertEqual((renamed_sub / "Inner_Pic.JPG").read_bytes(), b"pic")
        self.assertTrue((renamed_sub / "Nested Subfolder").is_dir())
        self.assertFalse(inner_file.exists())

        # Collision numbering for folders.
        self.assertTrue((self.target / "my-notes").is_dir())
        self.assertTrue((self.target / "my-notes (1)").is_dir())
        self.assertTrue((self.target / "my-notes (2)").is_dir())

        # Empty/reserved and dot/project folders remain untouched.
        self.assertTrue((self.target / "---").is_dir())
        self.assertTrue((self.target / "__CON__").is_dir())
        for protected in protected_dirs:
            self.assertTrue(protected.is_dir(), f"Protected folder should not be renamed: {protected}")

        # Full WAL undo restores all renamed folders cleanly.
        undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertTrue(sub_normal.is_dir())
        self.assertTrue((self.target / "My Notes").is_dir())
        self.assertTrue((self.target / "My_Notes!").is_dir())
        self.assertEqual(inner_file.read_bytes(), b"pic")

    def test_rename_locked_folder_is_skipped_without_crashing(self) -> None:
        locked_dir = self.target / "Busy Folder"
        locked_dir.mkdir()
        open_child = _make_old(locked_dir / "Open_File.txt", content=b"locked")
        free_dir = self.target / "Free Folder"
        free_dir.mkdir()

        # Open a child file handle so Windows raises PermissionError on folder rename,
        # and verify is_folder_locked pre-check also skips safely without crashing.
        with open(open_child, "rb"):
            exit_code = sweep.main([
                "--rename-folders", "--apply",
                "--target", str(self.target),
                "--log-dir", str(self.log_dir),
            ])
        self.assertEqual(exit_code, 0)
        self.assertTrue(locked_dir.is_dir())
        self.assertTrue(open_child.exists())
        self.assertTrue((self.target / "free-folder").is_dir())

        log_file = next(self.log_dir.glob("*.json"))
        payload = json.loads(log_file.read_text(encoding="utf-8"))
        statuses = {Path(e["source"]).name: e["status"] for e in payload["entries"]}
        self.assertEqual(statuses["Busy Folder"], "skipped")
        self.assertEqual(statuses["Free Folder"], "committed")

        # Also verify pre-move is_folder_locked check marks folder as skipped.
        free_dir_two = self.target / "Another_Dir"
        free_dir_two.mkdir()
        with mock.patch.object(sweep, "is_folder_locked", return_value=True):
            items, _ = sweep.build_rename_plan(
                [self.target], rename_files=False, rename_folders=True, allow_temp_sandbox=True
            )
        by_name = {Path(i["source"]).name: i for i in items}
        self.assertEqual(by_name["Another_Dir"]["status"], "skipped")
        self.assertIn("locked", by_name["Another_Dir"]["reason"].lower())

    def test_rename_both_nested_targets_and_reverse_undo_order(self) -> None:
        parent_sub = self.target / "Project Notes"
        inner_file = _make_old(parent_sub / "Meeting Minutes_01.TXT", content=b"notes")
        top_file = _make_old(self.target / "Top Summary!.PDF", content=b"top")

        apply_code = sweep.main([
            "--rename-only", "--rename-folders", "--apply",
            "--target", str(self.target),
            "--target", str(parent_sub),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(apply_code, 0)
        renamed_dir = self.target / "project-notes"
        self.assertTrue(renamed_dir.is_dir())
        self.assertEqual((renamed_dir / "meeting-minutes-01.txt").read_bytes(), b"notes")
        self.assertEqual((self.target / "top-summary.pdf").read_bytes(), b"top")

        # Undo must restore parent folder before restoring inner file so paths stay valid.
        undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertTrue(parent_sub.is_dir())
        self.assertEqual(inner_file.read_bytes(), b"notes")
        self.assertEqual(top_file.read_bytes(), b"top")

    def test_interactive_batch_rename_option_and_scopes(self) -> None:
        dir_one = self.root / "InteractiveOne"
        dir_two = self.root / "InteractiveTwo"
        f1 = _make_old(dir_one / "Budget Sheet 2026.XLSX", content=b"xl")
        s1 = dir_one / "Raw Assets"
        s1.mkdir()
        f2 = _make_old(dir_two / "Design_Draft v2.PDF", content=b"pdf")
        s2 = dir_two / "Old Exports"
        s2.mkdir()

        # Option 5 -> 6 (custom paths) -> dir_one, dir_two -> 'c' (both) -> 'n' (cancel)
        # Option 5 -> 6 (custom paths) -> dir_one, dir_two -> 'a' (files only) -> 'y' (apply)
        # Option 5 -> 6 (custom paths) -> dir_one -> 'b' (subfolders only) -> 'y' (apply)
        # Option 6 -> Exit
        inputs = iter([
            "5", "6", f"{dir_one}, {dir_two}", "c", "n",
            "5", "6", f"{dir_one}, {dir_two}", "a", "y",
            "5", "6", str(dir_one), "b", "y",
            "6",
        ])
        out_buf = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=inputs),
            contextlib.redirect_stdout(out_buf),
        ):
            code = sweep.run_interactive(
                [self.target], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True
            )

        output = out_buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("5. Batch rename files or folders (kebab-case)", output)
        self.assertIn("Rename cancelled.", output)
        self.assertFalse(f1.exists())
        self.assertFalse(f2.exists())
        self.assertEqual((dir_one / "budget-sheet-2026.xlsx").read_bytes(), b"xl")
        self.assertEqual((dir_two / "design-draft-v2.pdf").read_bytes(), b"pdf")
        self.assertTrue((dir_one / "raw-assets").is_dir())
        self.assertFalse(s1.exists())
        # s2 was in dir_two which was not included in the 'b' run.
        self.assertTrue(s2.is_dir())

    def test_existing_folder_matching_priority_guards_ties_and_undo(self) -> None:
        # Eligible pre-existing subfolders (exact on-disk casing preserved).
        chama_dir = self.target / "chama-report"
        chama_dir.mkdir()
        chama_root = self.target / "chama"
        chama_root.mkdir()
        mixed_dir = self.target / "Atlas Docs"
        mixed_dir.mkdir()
        alpha_dir = self.target / "alpha-zone"
        alpha_dir.mkdir()
        beta_dir = self.target / "beta-zone"
        beta_dir.mkdir()

        # Ignored folders: generic category, dot folder, project markers, and short/vague names.
        (self.target / "Documents").mkdir()
        (self.target / ".hidden-project").mkdir()
        git_proj = self.target / "git-widget"
        git_proj.mkdir()
        (git_proj / ".git").mkdir()
        py_proj = self.target / "python-widget"
        py_proj.mkdir()
        (py_proj / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
        for vague in ("new", "ab", "work", "misc", "temp", "files", "folder", "stuff", "final"):
            (self.target / vague).mkdir()

        # 1. Single loose file matches most-specific existing folder ("chama-report" beats "chama").
        f_chama = _make_old(self.target / "chama-report-december.pdf", content=b"chama")
        # 2. Title rule takes priority over existing-folder match ("Receipts" beats "chama-report").
        f_receipt = _make_old(self.target / "chama_report_receipt.pdf", content=b"receipt")
        # 3. Ignored folders ("Documents", ".hidden-project", "git-widget", "python-widget", "new", "ab")
        #    must NOT capture files; they fall through to extension fallback.
        f_docs = _make_old(self.target / "documents_outline.png", content=b"doc-img")
        f_hidden = _make_old(self.target / "hidden_project_notes.txt", content=b"hidden")
        f_git = _make_old(self.target / "git_widget_notes.txt", content=b"git")
        f_py = _make_old(self.target / "python_widget_notes.txt", content=b"py")
        f_vague = _make_old(self.target / "ab_work_misc_stuff_notes.txt", content=b"vague")
        # 4. Ambiguous tie between "alpha-zone" (2 tokens) and "beta-zone" (2 tokens) stays unmatched.
        f_tie = _make_old(self.target / "alpha_zone_beta_zone_summary.txt", content=b"tie")
        # 5. Direct helper check for match_existing_folders.
        direct_matches = clustering.match_existing_folders(
            self.target,
            ["chama-report-december.pdf", "alpha_zone_beta_zone_summary.txt", "ab_notes.txt"],
        )
        self.assertEqual(direct_matches, {"chama-report-december.pdf": "chama-report"})

        # Build plan without kebab-case: check reasons, priorities, and clustering isolation.
        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True, kebab_case=False)
        by_name = {Path(i["source"]).name: i for i in items}
        self.assertEqual(by_name["chama-report-december.pdf"]["category"], "chama-report")
        self.assertEqual(by_name["chama-report-december.pdf"]["rule"], "Existing folder: chama-report")
        self.assertEqual(by_name["chama-report-december.pdf"]["reason"], "existing folder: chama-report")

        self.assertEqual(by_name["chama_report_receipt.pdf"]["category"], "Receipts")
        self.assertEqual(by_name["chama_report_receipt.pdf"]["rule"], "Title: Receipts")

        self.assertEqual(by_name["documents_outline.png"]["category"], "Images")
        self.assertEqual(by_name["hidden_project_notes.txt"]["category"], "Documents")
        self.assertEqual(by_name["git_widget_notes.txt"]["category"], "Documents")
        self.assertEqual(by_name["python_widget_notes.txt"]["category"], "Documents")
        self.assertEqual(by_name["ab_work_misc_stuff_notes.txt"]["category"], "Documents")
        self.assertEqual(by_name["alpha_zone_beta_zone_summary.txt"]["category"], "Documents")

        # Existing-folder items must not be re-clustered by discover_clusters even with 3+ files.
        _make_old(self.target / "chama-report-jan.pdf", content=b"jan")
        _make_old(self.target / "chama-report-feb.pdf", content=b"feb")
        items_three, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        clusters = clustering.discover_clusters(items_three)
        self.assertEqual(clusters, [])

        # Existing folder preserves exact mixed-case on-disk name with --kebab ON,
        # normalises moved filename to kebab-case, resolves collisions, and undoes cleanly.
        _make_old(mixed_dir / "atlas-docs-notes.txt", content=b"existing-atlas")
        f_atlas = _make_old(self.target / "Atlas_Docs Notes!.TXT", content=b"incoming-atlas")

        dry_buf = io.StringIO()
        with contextlib.redirect_stdout(dry_buf):
            dry_code = sweep.main([
                "--kebab",
                "--target", str(self.target),
                "--rules", str(DEFAULT_RULES_PATH),
                "--log-dir", str(self.log_dir),
            ])
        self.assertEqual(dry_code, 0)
        self.assertIn("Existing folder: chama-report", dry_buf.getvalue())
        self.assertIn("Existing folder: Atlas Docs", dry_buf.getvalue())
        self.assertTrue(f_chama.exists() and f_atlas.exists())

        apply_code = sweep.main([
            "--apply", "--kebab",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(apply_code, 0)
        # "Atlas Docs" exact on-disk name is preserved (not converted to "atlas-docs"),
        # while the moved file is kebab-cased and collision-numbered.
        self.assertIn("Atlas Docs", [p.name for p in self.target.iterdir()])
        self.assertEqual((mixed_dir / "atlas-docs-notes.txt").read_bytes(), b"existing-atlas")
        self.assertEqual((mixed_dir / "atlas-docs-notes (1).txt").read_bytes(), b"incoming-atlas")
        self.assertEqual((chama_dir / "chama-report-december.pdf").read_bytes(), b"chama")
        self.assertEqual((self.target / "receipts" / "chama-report-receipt.pdf").read_bytes(), b"receipt")
        self.assertFalse(f_chama.exists())
        self.assertFalse(f_receipt.exists())
        self.assertFalse(f_atlas.exists())

        # Full WAL undo restores all files cleanly.
        undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertEqual(f_chama.read_bytes(), b"chama")
        self.assertEqual(f_receipt.read_bytes(), b"receipt")
        self.assertEqual(f_docs.read_bytes(), b"doc-img")
        self.assertEqual(f_hidden.read_bytes(), b"hidden")
        self.assertEqual(f_git.read_bytes(), b"git")
        self.assertEqual(f_py.read_bytes(), b"py")
        self.assertEqual(f_vague.read_bytes(), b"vague")
        self.assertEqual(f_tie.read_bytes(), b"tie")
        self.assertEqual(f_atlas.read_bytes(), b"incoming-atlas")
        self.assertEqual((mixed_dir / "atlas-docs-notes.txt").read_bytes(), b"existing-atlas")

    def test_letter_digit_boundary_tokenisation_matching_and_clustering(self) -> None:
        self.assertEqual(clustering.tokenise_stem("REPORT1"), ["report"])
        self.assertEqual(clustering.tokenise_stem("Invoice2026"), ["invoice"])
        self.assertEqual(clustering.tokenise_stem("2026Tax"), ["tax"])
        self.assertEqual(clustering.tokenise_stem("CHAMA REPORT1"), ["chama", "report"])
        # Version, meridiem, ordinal, episode, and media tags remain filtered as noise.
        self.assertEqual(clustering.tokenise_stem("meeting_10am_v2_1st_mp3_s01e01"), ["meeting"])

        (self.target / "chama-report").mkdir()
        _make_old(self.target / "CHAMA REPORT1.pdf", content=b"chama")
        _make_old(self.target / "Budget1.pdf", content=b"b1")
        _make_old(self.target / "Budget2.pdf", content=b"b2")
        _make_old(self.target / "Budget3.pdf", content=b"b3")

        items, _ = sweep.build_plan([self.target], self.rules, allow_temp_sandbox=True)
        by_name = {Path(i["source"]).name: i for i in items}
        self.assertEqual(by_name["CHAMA REPORT1.pdf"]["category"], "chama-report")
        self.assertEqual(by_name["CHAMA REPORT1.pdf"]["rule"], "Existing folder: chama-report")

        clusters = clustering.discover_clusters(items)
        self.assertEqual([(c.label, len(c.item_indices)) for c in clusters], [("Budget", 3)])

    def test_rename_folders_and_inner_files_shields_wal_order_and_undo(self) -> None:
        # Safe subfolder with messy inner files, collision, temp file, and reserved fallback.
        proj_dir = self.target / "My Project"
        draft = _make_old(proj_dir / "Draft FINAL.pdf", content=b"draft-final-bytes")
        draft_dup = _make_old(proj_dir / "Draft_Final!.PDF", content=b"draft-dup-bytes")
        office_tmp = _make_old(proj_dir / "~$Draft FINAL.pdf", content=b"office-tmp")
        reserved_inner = _make_old(proj_dir / "__CON__.txt", content=b"con-inner")

        # Already-kebab subfolder with messy inner file still renames the inner file.
        kebab_dir = self.target / "already-kebab"
        inner_messy = _make_old(kebab_dir / "Meeting Notes_2026!.TXT", content=b"notes-bytes")

        # Cloud-sync root folders, dot folders, and project-marker folders must stay untouched
        # along with any files inside them.
        shielded_files: list[Path] = []
        for cloud_name in ("OneDrive", "OneDrive - Acme", "Dropbox", "Google Drive", "iCloudDrive"):
            c_dir = self.target / cloud_name
            shielded_files.append(_make_old(c_dir / "Messy Cloud File.PDF", content=b"cloud"))

        dot_dir = self.target / ".Secret Workspace"
        shielded_files.append(_make_old(dot_dir / "Secret File.TXT", content=b"secret"))

        marker_dir = self.target / "Web App"
        marker_dir.mkdir()
        (marker_dir / "package.json").write_text("{}", encoding="utf-8")
        shielded_files.append(_make_old(marker_dir / "App Notes.MD", content=b"app"))

        # Dry-run preview first: must not modify disk or create logs.
        dry_buf = io.StringIO()
        with contextlib.redirect_stdout(dry_buf):
            dry_code = sweep.main([
                "--rename-only", "--rename-folders",
                "--target", str(self.target),
                "--log-dir", str(self.log_dir),
            ])
        self.assertEqual(dry_code, 0)
        self.assertIn("DRY-RUN PREVIEW", dry_buf.getvalue())
        self.assertIn("draft-final.pdf", dry_buf.getvalue())
        self.assertIn("my-project", dry_buf.getvalue())
        self.assertTrue(proj_dir.is_dir() and draft.exists())
        self.assertFalse(self.log_dir.exists())

        # Apply: renames inner files first, then parent folder, skipping shielded folders.
        apply_code = sweep.main([
            "--rename-only", "--rename-folders", "--apply",
            "--target", str(self.target),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(apply_code, 0)

        renamed_proj = self.target / "my-project"
        self.assertTrue(renamed_proj.is_dir())
        self.assertFalse(proj_dir.exists())
        self.assertEqual((renamed_proj / "draft-final.pdf").read_bytes(), b"draft-final-bytes")
        self.assertEqual((renamed_proj / "draft-final (1).pdf").read_bytes(), b"draft-dup-bytes")
        self.assertEqual((renamed_proj / "~$Draft FINAL.pdf").read_bytes(), b"office-tmp")
        self.assertEqual((renamed_proj / "__CON__.txt").read_bytes(), b"con-inner")
        self.assertEqual((kebab_dir / "meeting-notes-2026.txt").read_bytes(), b"notes-bytes")
        self.assertFalse(inner_messy.exists())

        for shielded in shielded_files:
            self.assertTrue(shielded.exists(), f"Shielded file must stay untouched: {shielded}")
            self.assertTrue(shielded.parent.is_dir())

        # Verify WAL entry ordering: inner files precede their parent folder.
        log_file = next(self.log_dir.glob("*.json"))
        log_payload = json.loads(log_file.read_text(encoding="utf-8"))
        committed_entries = [e for e in log_payload["entries"] if e["status"] == "committed"]
        inner_idx = next(i for i, e in enumerate(committed_entries) if Path(e["source"]).name == "Draft FINAL.pdf")
        folder_idx = next(i for i, e in enumerate(committed_entries) if Path(e["source"]).name == "My Project")
        self.assertLess(inner_idx, folder_idx)

        # Undo restores both parent folder name and original inner filenames byte for byte.
        undo_code = sweep.main(["undo", "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertTrue(proj_dir.is_dir())
        self.assertFalse(renamed_proj.exists())
        self.assertEqual(draft.read_bytes(), b"draft-final-bytes")
        self.assertEqual(draft_dup.read_bytes(), b"draft-dup-bytes")
        self.assertEqual(office_tmp.read_bytes(), b"office-tmp")
        self.assertEqual(reserved_inner.read_bytes(), b"con-inner")
        self.assertEqual(inner_messy.read_bytes(), b"notes-bytes")

        # PermissionError during inner-file rename marks entry skipped without crashing.
        perm_dir = self.root / "PermBox"
        perm_file = _make_old(perm_dir / "Sub Safe" / "Locked Inner.TXT", content=b"perm")
        items, _ = sweep.build_rename_plan(
            [perm_dir], rename_files=True, rename_folders=True, allow_temp_sandbox=True
        )
        with mock.patch("filesweep.sweep.shutil.move", side_effect=PermissionError("Access denied")):
            perm_run_id, perm_summary = sweep.apply_plan(items, [perm_dir], DEFAULT_RULES_PATH, self.log_dir)
        self.assertIsNotNone(perm_run_id)
        self.assertEqual(perm_summary["failed"], 0)
        self.assertEqual(perm_summary["skipped"], 1)
        self.assertEqual(perm_summary["committed"], 1)
        self.assertTrue((perm_dir / "sub-safe" / "Locked Inner.TXT").exists())
        self.assertFalse(perm_file.exists())

        # Interactive option 5 -> scope 'c' ("Folders and files inside them") -> 'y'.
        inter_root = self.root / "InteractiveNested"
        inter_sub = inter_root / "Client Docs"
        inter_inner = _make_old(inter_sub / "Invoice Draft!.PDF", content=b"inter-inner")
        inter_out = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["5", "6", str(inter_root), "c", "y", "6"])),
            contextlib.redirect_stdout(inter_out),
        ):
            inter_code = sweep.run_interactive([self.target], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True)
        self.assertEqual(inter_code, 0)
        self.assertIn("Folders and files inside them", inter_out.getvalue())
        self.assertEqual((inter_root / "client-docs" / "invoice-draft.pdf").read_bytes(), b"inter-inner")
        self.assertFalse(inter_inner.exists())

    def test_version_cli_flag_and_fallback(self) -> None:
        buf = io.StringIO()
        with (
            mock.patch("importlib.metadata.version", return_value="3.1.4") as mock_version,
            contextlib.redirect_stdout(buf),
        ):
            with self.assertRaises(SystemExit) as ctx:
                sweep.main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(buf.getvalue().strip(), "sweep 3.1.4")
        mock_version.assert_called_once_with("filesweep-cli")

        fallback_buf = io.StringIO()
        with (
            mock.patch("importlib.metadata.version", side_effect=sweep.importlib.metadata.PackageNotFoundError) as mock_fb,
            contextlib.redirect_stdout(fallback_buf),
        ):
            with self.assertRaises(SystemExit) as fb_ctx:
                sweep.main(["--version"])
        self.assertEqual(fb_ctx.exception.code, 0)
        self.assertEqual(fallback_buf.getvalue().strip(), f"sweep {sweep.FALLBACK_VERSION}")
        mock_fb.assert_called_once_with("filesweep-cli")

    def test_wal_rich_metadata_undone_marking_and_descriptive_listing(self) -> None:
        from datetime import datetime, timezone

        # Run 1: Sort 2 files.
        f1 = _make_old(self.target / "report.pdf", content=b"pdf")
        f2 = _make_old(self.target / "photo.png", content=b"png")
        code_sort = sweep.main([
            "--apply",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(code_sort, 0)

        # Run 2: Batch rename 1 file and 1 folder.
        rename_dir = self.root / "RenameBox"
        _make_old(rename_dir / "Draft Notes.TXT", content=b"notes")
        (rename_dir / "Raw Assets").mkdir()
        code_rename = sweep.main([
            "--rename-only", "--rename-folders", "--apply",
            "--target", str(rename_dir),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(code_rename, 0)

        logs = sorted(
            self.log_dir.glob("*.json"),
            key=lambda p: json.loads(p.read_text(encoding="utf-8"))["created_at"],
        )
        self.assertEqual(len(logs), 2)
        sort_payload = json.loads(logs[0].read_text(encoding="utf-8"))
        rename_payload = json.loads(logs[1].read_text(encoding="utf-8"))

        self.assertEqual(sort_payload["mode"], "Sort")
        self.assertFalse(sort_payload["undone"])
        self.assertEqual(sort_payload["summary"]["file_moves"], 2)
        self.assertEqual(sort_payload["summary"]["folder_renames"], 0)
        self.assertEqual(sort_payload["targets"], [str(self.target.resolve(strict=False))])

        self.assertEqual(rename_payload["mode"], "Batch rename")
        self.assertFalse(rename_payload["undone"])
        self.assertEqual(rename_payload["summary"]["file_renames"], 1)
        self.assertEqual(rename_payload["summary"]["folder_renames"], 1)

        # Undo only the batch rename run; verify log is preserved and marked [Undone].
        undo_code = sweep.main(["undo", "--run", rename_payload["run_id"], "--log-dir", str(self.log_dir)])
        self.assertEqual(undo_code, 0)
        self.assertTrue(logs[1].exists())
        undone_payload = json.loads(logs[1].read_text(encoding="utf-8"))
        self.assertTrue(undone_payload["undone"])
        self.assertEqual(undone_payload["status"], "undone")

        # Verify descriptive CLI listing output (`sweep undo --list`) and relative time formatting.
        list_buf = io.StringIO()
        with contextlib.redirect_stdout(list_buf):
            list_code = sweep.main(["undo", "--list", "--log-dir", str(self.log_dir)])
        self.assertEqual(list_code, 0)
        list_out = list_buf.getvalue()
        self.assertIn("[Undone]", list_out)
        self.assertIn("[Active]", list_out)
        self.assertIn("Batch rename | 1 file, 1 folder", list_out)
        self.assertIn("Sort | 2 files moved", list_out)
        self.assertIn(str(self.target.resolve(strict=False)), list_out)
        self.assertIn(str(rename_dir.resolve(strict=False)), list_out)
        self.assertFalse(f1.exists())
        self.assertFalse(f2.exists())

        fixed_now = datetime(2026, 12, 3, 16, 22, tzinfo=timezone.utc)
        two_mins_earlier = datetime(2026, 12, 3, 16, 20, tzinfo=timezone.utc)
        expected_local = two_mins_earlier.astimezone().strftime("%d %b %Y, %H:%M")
        self.assertEqual(
            sweep.format_relative_timestamp(two_mins_earlier, now=fixed_now),
            f"2 mins ago ({expected_local})",
        )

    def test_legacy_wal_backward_compatibility_and_ten_run_cap(self) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        # Legacy active Sort log without mode, summary, targets, or created_at.
        legacy_sort = {
            "run_id": "20260101T100000Z_legacys1",
            "status": "completed",
            "entries": [
                {
                    "index": 0,
                    "source": str(self.target / "alpha.pdf"),
                    "destination": str(self.target / "Documents" / "alpha.pdf"),
                    "rule": "Ext: Documents",
                    "status": "committed",
                },
                {
                    "index": 1,
                    "source": str(self.target / "beta.png"),
                    "destination": str(self.target / "Images" / "beta.png"),
                    "rule": "Ext: Images",
                    "status": "committed",
                },
                {
                    "index": 2,
                    "source": str(self.target / "skip.lnk"),
                    "destination": "",
                    "rule": "-",
                    "status": "skipped",
                },
            ],
        }
        # Legacy undone Batch rename log without mode, summary, targets, or undone boolean.
        legacy_rename = {
            "run_id": "20260102T110000Z_legacyr2",
            "status": "undone",
            "entries": [
                {
                    "index": 0,
                    "source": str(self.root / "Desktop" / "Old Name.txt"),
                    "destination": str(self.root / "Desktop" / "old-name.txt"),
                    "rule": "Rename: File",
                    "entry_type": "file",
                    "status": "undone",
                },
                {
                    "index": 1,
                    "source": str(self.root / "Desktop" / "Old Folder"),
                    "destination": str(self.root / "Desktop" / "old-folder"),
                    "rule": "Rename: Folder",
                    "entry_type": "folder",
                    "status": "undone",
                },
            ],
        }
        (self.log_dir / "20260101T100000Z_legacys1.json").write_text(json.dumps(legacy_sort), encoding="utf-8")
        (self.log_dir / "20260102T110000Z_legacyr2.json").write_text(json.dumps(legacy_rename), encoding="utf-8")

        # Add 10 newer logs so total = 12, testing the 10-run display cap without deleting logs.
        for idx in range(10):
            rid = f"20260201T0000{idx:02d}Z_newer{idx:02d}"
            payload = {
                "run_id": rid,
                "created_at": f"2026-02-01T00:00:{idx:02d}+00:00",
                "mode": "Sort",
                "targets": [str(self.target)],
                "status": "completed",
                "undone": False,
                "summary": {"file_moves": 1, "file_renames": 0, "folder_renames": 0, "skipped": 0, "failed": 0},
                "entries": [],
            }
            (self.log_dir / f"{rid}.json").write_text(json.dumps(payload), encoding="utf-8")

        runs = sweep.load_wal_runs(self.log_dir)
        self.assertEqual(len(runs), 12)
        capped_text = sweep.format_undo_list(runs, limit=10)
        self.assertIn("2 older runs not shown; all logs preserved", capped_text)
        self.assertNotIn("20260101T100000Z_legacys1", capped_text)

        # Directly format only the 2 legacy runs to verify backward-compatible inference.
        legacy_runs = [r for r in runs if "legacy" in r["run_id"]]
        legacy_text = sweep.format_undo_list(legacy_runs, limit=10)
        self.assertIn("[Active]", legacy_text)
        self.assertIn("Sort | 2 files moved", legacy_text)
        self.assertIn(str(self.target), legacy_text)
        self.assertIn("[Undone]", legacy_text)
        self.assertIn("Batch rename | 1 file, 1 folder", legacy_text)
        self.assertIn(str(self.root / "Desktop"), legacy_text)
        self.assertEqual(len(list(self.log_dir.glob("*.json"))), 12)

    def test_undo_dry_run_and_interactive_preview_confirmation(self) -> None:
        files = [_make_old(self.target / f"doc_{i}.txt", content=f"body-{i}".encode("utf-8")) for i in range(7)]
        apply_code = sweep.main([
            "--apply",
            "--target", str(self.target),
            "--rules", str(DEFAULT_RULES_PATH),
            "--log-dir", str(self.log_dir),
        ])
        self.assertEqual(apply_code, 0)
        for f in files:
            self.assertFalse(f.exists())

        # CLI `sweep undo --dry-run` previews all 7 items without modifying disk or log status.
        dry_buf = io.StringIO()
        with contextlib.redirect_stdout(dry_buf):
            dry_code = sweep.main(["undo", "--dry-run", "--log-dir", str(self.log_dir)])
        self.assertEqual(dry_code, 0)
        dry_out = dry_buf.getvalue()
        self.assertIn("DRY-RUN PREVIEW (no disk changes made)", dry_out)
        for i in range(7):
            self.assertIn(f"doc_{i}.txt", dry_out)
        log_file = next(self.log_dir.glob("*.json"))
        self.assertFalse(json.loads(log_file.read_text(encoding="utf-8"))["undone"])

        # Interactive Option 4: select run 1, see 5 preview items + "... and 2 more", decline with 'n'.
        cancel_buf = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["1", "n"])) as mock_cancel_input,
            contextlib.redirect_stdout(cancel_buf),
        ):
            sweep._interactive_undo(self.log_dir)
        cancel_out = cancel_buf.getvalue()
        self.assertIn("... and 2 more", cancel_out)
        self.assertTrue(
            any("Restore these items now? (y/n)" in str(call) for call in mock_cancel_input.call_args_list)
        )
        self.assertIn("Undo cancelled.", cancel_out)
        self.assertFalse(files[0].exists())

        # Interactive Option 4: select run 1, confirm with 'y', then verify run is [Undone] and cannot re-undo.
        confirm_buf = io.StringIO()
        with mock.patch("builtins.input", side_effect=iter(["1", "y"])), contextlib.redirect_stdout(confirm_buf):
            sweep._interactive_undo(self.log_dir)
        self.assertIn("Undo complete for run ", confirm_buf.getvalue())
        for i, f in enumerate(files):
            self.assertEqual(f.read_bytes(), f"body-{i}".encode("utf-8"))

        reselect_buf = io.StringIO()
        with mock.patch("builtins.input", side_effect=iter(["1"])), contextlib.redirect_stdout(reselect_buf):
            sweep._interactive_undo(self.log_dir)
        self.assertIn("[Undone]", reselect_buf.getvalue())
        self.assertIn("has already been undone.", reselect_buf.getvalue())

    def test_dry_run_separates_planned_from_grouped_skipped_summary(self) -> None:
        _make_old(self.target / "report.pdf", content=b"pdf")
        _make_old(self.target / "photo.png", content=b"png")
        _make_old(self.target / "App.lnk", content=b"lnk")
        _make_old(self.target / "desktop.ini", content=b"ini")
        fresh = self.target / "fresh.pdf"
        fresh.write_bytes(b"fresh")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = sweep.main([
                "--target", str(self.target),
                "--rules", str(DEFAULT_RULES_PATH),
                "--log-dir", str(self.log_dir),
            ])

        out = buf.getvalue()
        self.assertEqual(code, 0)
        self.assertIn("PLANNED CHANGES (2)", out)
        self.assertIn("report.pdf", out)
        self.assertIn("photo.png", out)
        self.assertNotIn("Status", out)
        self.assertIn("SKIPPED (3)", out)
        self.assertIn("Excluded file type (.lnk): 1", out)
        self.assertIn("Excluded file type (.ini): 1", out)
        self.assertIn("Modified within last 24 hours: 1", out)
        self.assertNotIn("App.lnk", out)
        self.assertNotIn("desktop.ini", out)
        self.assertNotIn("fresh.pdf", out)
        self.assertIn("Run with --show-skipped to list every skipped path.", out)
        self.assertIn("Summary by category:", out)
        self.assertIn("Documents: 1", out)
        self.assertIn("Images: 1", out)
        self.assertIn("Skipped: 3", out)

        # When zero items are planned, show explicit empty message alongside grouped skip counts.
        kebab_dir = self.root / "OnlySkipped"
        _make_old(kebab_dir / "already-kebab.txt", content=b"k")
        recent_kebab = kebab_dir / "Fresh File.txt"
        recent_kebab.parent.mkdir(parents=True, exist_ok=True)
        recent_kebab.write_bytes(b"f")

        zero_buf = io.StringIO()
        with contextlib.redirect_stdout(zero_buf):
            zero_code = sweep.main([
                "--rename-only",
                "--target", str(kebab_dir),
                "--log-dir", str(self.log_dir),
            ])
        zero_out = zero_buf.getvalue()
        self.assertEqual(zero_code, 0)
        self.assertIn("PLANNED CHANGES (0): Nothing to move or rename.", zero_out)
        self.assertIn("SKIPPED (2)", zero_out)
        self.assertIn("Already in kebab-case: 1", zero_out)
        self.assertIn("Modified within last 24 hours: 1", zero_out)
        self.assertNotIn("already-kebab.txt", zero_out)
        self.assertNotIn("Fresh File.txt", zero_out)

    def test_show_skipped_flag_and_apply_results_separation(self) -> None:
        _make_old(self.target / "report.pdf", content=b"pdf")
        _make_old(self.target / "App.lnk", content=b"lnk")
        fresh = self.target / "fresh.pdf"
        fresh.write_bytes(b"fresh")

        dry_buf = io.StringIO()
        with contextlib.redirect_stdout(dry_buf):
            dry_code = sweep.main([
                "--show-skipped",
                "--target", str(self.target),
                "--rules", str(DEFAULT_RULES_PATH),
                "--log-dir", str(self.log_dir),
            ])
        dry_out = dry_buf.getvalue()
        self.assertEqual(dry_code, 0)
        self.assertIn("PLANNED CHANGES (1)", dry_out)
        self.assertIn("SKIPPED (2)", dry_out)
        self.assertIn("SKIPPED ITEMS (2)", dry_out)
        self.assertIn("Path", dry_out)
        self.assertIn("Reason", dry_out)
        self.assertIn("App.lnk", dry_out)
        self.assertIn("fresh.pdf", dry_out)
        self.assertNotIn("Run with --show-skipped to list every skipped path.", dry_out)

        # Default --apply separates APPLIED CHANGES from SKIPPED summary without skipped paths.
        apply_buf = io.StringIO()
        with contextlib.redirect_stdout(apply_buf):
            apply_code = sweep.main([
                "--apply",
                "--target", str(self.target),
                "--rules", str(DEFAULT_RULES_PATH),
                "--log-dir", str(self.log_dir),
            ])
        apply_out = apply_buf.getvalue()
        self.assertEqual(apply_code, 0)
        self.assertIn("APPLY RESULTS", apply_out)
        self.assertIn("APPLIED CHANGES (1)", apply_out)
        self.assertIn("report.pdf", apply_out)
        self.assertIn("SKIPPED (2)", apply_out)
        self.assertNotIn("App.lnk", apply_out)
        self.assertNotIn("fresh.pdf", apply_out)
        self.assertIn("Run with --show-skipped to list every skipped path.", apply_out)
        self.assertIn("Summary by category:", apply_out)
        self.assertIn("Documents: 1", apply_out)
        self.assertIn("Skipped: 2", apply_out)

        # --apply --show-skipped also prints the separate SKIPPED ITEMS table after apply.
        apply_dir = self.root / "ApplyShowSkipped"
        _make_old(apply_dir / "Messy Name.txt", content=b"m")
        _make_old(apply_dir / "clean-name.txt", content=b"c")
        apply_show_buf = io.StringIO()
        with contextlib.redirect_stdout(apply_show_buf):
            apply_show_code = sweep.main([
                "--rename-only", "--apply", "--show-skipped",
                "--target", str(apply_dir),
                "--log-dir", str(self.log_dir),
            ])
        apply_show_out = apply_show_buf.getvalue()
        self.assertEqual(apply_show_code, 0)
        self.assertIn("APPLIED CHANGES (1)", apply_show_out)
        self.assertIn("clean-name.txt", apply_show_out)
        self.assertIn("SKIPPED ITEMS (1)", apply_show_out)
        self.assertIn("Already in kebab-case", apply_show_out)
        self.assertNotIn("Run with --show-skipped to list every skipped path.", apply_show_out)

    def test_interactive_preview_show_skipped_before_confirm(self) -> None:
        doc = _make_old(self.target / "Notes Draft.txt", content=b"doc")
        _make_old(self.target / "Shortcut.lnk", content=b"lnk")
        _make_old(self.target / "clean-item.txt", content=b"clean")

        # Guided sort: enter '1', inspect skipped paths with 's', cancel with 'n', then exit '6'.
        guided_out = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["1", "s", "n", "6"])),
            contextlib.redirect_stdout(guided_out),
        ):
            code_guided = sweep.run_interactive(
                [self.target], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True
            )
        guided_text = guided_out.getvalue()
        self.assertEqual(code_guided, 0)
        self.assertIn("PLANNED CHANGES (2)", guided_text)
        self.assertIn("SKIPPED (1)", guided_text)
        self.assertIn("SKIPPED ITEMS (1)", guided_text)
        self.assertIn("Shortcut.lnk", guided_text)
        self.assertIn("Move cancelled.", guided_text)
        self.assertTrue(doc.exists())

        # Batch rename: option '5', current target '1', files only 'a', inspect skipped 's', confirm 'y', exit '6'.
        batch_out = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["5", "1", "a", "s", "y", "6"])),
            contextlib.redirect_stdout(batch_out),
        ):
            code_batch = sweep.run_interactive(
                [self.target], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True
            )
        batch_text = batch_out.getvalue()
        self.assertEqual(code_batch, 0)
        self.assertIn("PLANNED CHANGES (1)", batch_text)
        self.assertIn("SKIPPED (2)", batch_text)
        self.assertIn("SKIPPED ITEMS (2)", batch_text)
        self.assertIn("clean-item.txt", batch_text)
        self.assertIn("Already in kebab-case", batch_text)
        self.assertIn("APPLIED CHANGES (1)", batch_text)
        self.assertTrue((self.target / "notes-draft.txt").exists())

        # Guided sort with 0 planned files and 1 skipped file allows viewing skipped items via 's'.
        only_skip_dir = self.root / "InteractiveOnlySkipped"
        _make_old(only_skip_dir / "only.lnk", content=b"lnk")
        only_skip_out = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["1", "s", "6"])),
            contextlib.redirect_stdout(only_skip_out),
        ):
            code_only_skip = sweep.run_interactive(
                [only_skip_dir], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True
            )
        self.assertEqual(code_only_skip, 0)
        self.assertIn("PLANNED CHANGES (0): Nothing to move or rename.", only_skip_out.getvalue())
        self.assertIn("SKIPPED ITEMS (1)", only_skip_out.getvalue())
        self.assertIn("only.lnk", only_skip_out.getvalue())

    def test_hard_constraints_no_deletion_apis_or_em_dashes(self) -> None:
        init_src = (PACKAGE_DIR / "__init__.py").read_text(encoding="utf-8")
        sweep_src = (PACKAGE_DIR / "sweep.py").read_text(encoding="utf-8")
        clustering_src = (PACKAGE_DIR / "clustering.py").read_text(encoding="utf-8")
        rules_src = DEFAULT_RULES_PATH.read_text(encoding="utf-8")
        readme_src = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        pyproject_src = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        tests_src = Path(__file__).read_text(encoding="utf-8")

        for source in (init_src, sweep_src, clustering_src):
            for forbidden in ("unlink(", "rmdir(", "rmtree("):
                self.assertNotIn(forbidden, source)
        for content in (init_src, sweep_src, clustering_src, rules_src, readme_src, pyproject_src, tests_src):
            self.assertNotIn("\u2014", content)
            self.assertNotIn("\u2192", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
