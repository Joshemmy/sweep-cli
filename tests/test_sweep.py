"""Automated sandbox tests for Sweep v1."""

from __future__ import annotations

import contextlib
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

import sweep  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = REPO_ROOT / "rules.json"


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
        self.assertIn("Source", output)
        self.assertIn("Destination", output)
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

        with mock.patch("sweep.shutil.move", side_effect=spy_move):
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

        with mock.patch("sweep.shutil.move", side_effect=crashing_move):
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
        # switches to a custom sandbox folder (4 -> 5), previews (1), cancels apply (2 -> no),
        # confirms apply (2 -> yes), undoes run 1 (3 -> 1), and exits (5).
        inputs = iter([
            "4", "5", str(alt_target),
            "1",
            "2", "no",
            "2", "yes",
            "3", "1",
            "5",
        ])
        out_buf = io.StringIO()
        with (
            mock.patch.object(sys.stdin, "isatty", return_value=True),
            mock.patch.object(sweep, "default_targets", return_value=[self.target]),
            mock.patch.object(sweep, "default_rules_path", return_value=DEFAULT_RULES_PATH),
            mock.patch.object(sweep, "default_log_dir", return_value=self.log_dir),
            mock.patch("builtins.input", side_effect=inputs),
            contextlib.redirect_stdout(out_buf),
        ):
            exit_code = sweep.main([])

        output = out_buf.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn("=== Sweep v2 Interactive Mode ===", output)
        self.assertIn(".pdf: 1, .png: 1, .lnk: 1", output)
        self.assertIn("Loose files found: 2 planned, 1 skipped", output)
        self.assertIn("Title: Receipts", output)
        self.assertIn("Ext: Images", output)
        self.assertIn("Move cancelled.", output)
        self.assertIn("Apply complete (run ", output)
        self.assertIn("Undo complete for run ", output)
        self.assertEqual(title_file.read_bytes(), b"inv")
        self.assertEqual(ext_file.read_bytes(), b"pic")

        # Part B: verify initial extension breakdown when sandbox target is active at startup.
        buf_b = io.StringIO()
        with (
            mock.patch("builtins.input", side_effect=iter(["5"])),
            contextlib.redirect_stdout(buf_b),
        ):
            code_b = sweep.run_interactive(
                [self.target], DEFAULT_RULES_PATH, self.log_dir, allow_temp_sandbox=True
            )
        self.assertEqual(code_b, 0)
        self.assertIn("File types: .txt: 1", buf_b.getvalue())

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

    def test_hard_constraints_no_deletion_apis_or_em_dashes(self) -> None:
        sweep_src = (REPO_ROOT / "sweep.py").read_text(encoding="utf-8")
        rules_src = DEFAULT_RULES_PATH.read_text(encoding="utf-8")
        tests_src = Path(__file__).read_text(encoding="utf-8")

        for forbidden in ("unlink(", "rmdir(", "rmtree("):
            self.assertNotIn(forbidden, sweep_src)
        for content in (sweep_src, rules_src, tests_src):
            self.assertNotIn("\u2014", content)
            self.assertNotIn("\u2192", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
