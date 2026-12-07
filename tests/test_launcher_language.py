"""Tests for the launcher: the session language (menu key L, saved by
compute.py in cct_settings.json), the session summary's symbol count, file
reading and the menu keys. Every settings test writes to a temporary file;
the real cct_settings.json is never written (checked at the end).
Run: python -m unittest tests.test_launcher_language -v"""
import builtins
import codecs
import io
import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import ProcessPoolExecutor
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (ROOT, os.path.join(ROOT, "scripts"), os.path.join(ROOT, "tests")):
    if path not in sys.path:
        sys.path.insert(0, path)

import compute  # noqa: E402
import ngram_scoring as ns  # noqa: E402
import session  # noqa: E402
import symbols  # noqa: E402
from theme import strip_ansi  # noqa: E402

REAL_SETTINGS = os.path.join(ROOT, "cct_settings.json")
FIGARO_AD = "N — 1rc 175t6e 4 p 87f5c 87 be68 b6ct 6cj 20 06rc."
_real_settings_before = None


def _read_real_settings():
    try:
        with open(REAL_SETTINGS, "rb") as handle:
            return handle.read()
    except OSError:
        return None


def setUpModule():
    global _real_settings_before
    _real_settings_before = _read_real_settings()


def tearDownModule():
    if _read_real_settings() != _real_settings_before:
        raise AssertionError("the tests changed the real cct_settings.json")


def _language_in_worker():
    """Runs in a worker process: the language it sees."""
    return ns.current_language()


class SettingsTestCase(unittest.TestCase):
    """compute's settings file redirected to a temporary file; compute's cache
    and the environment (CCT_LANGUAGE) restored after each test."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "cct_settings.json")
        for patcher in (mock.patch.object(compute, "SETTINGS_PATH", self.path),
                        mock.patch.dict(compute._cache, clear=True),
                        mock.patch.dict(os.environ),
                        mock.patch.object(compute, "apply_priority")):   # leave this process's priority alone
            patcher.start()
            self.addCleanup(patcher.stop)

    def write(self, settings):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(settings, handle)
        compute._cache.clear()

    def read(self):
        with open(self.path, encoding="utf-8") as handle:
            return json.load(handle)


class LanguageSettingTests(SettingsTestCase):
    def test_language_round_trips_through_the_settings_file(self):
        self.write({"workers": 3, "priority": "normal"})
        self.assertEqual(compute.save_language("French"), "french")
        self.assertEqual(self.read(), {"workers": 3, "priority": "normal", "language": "french"})
        compute._cache.clear()                       # as at the next launch
        os.environ.pop(ns.LANGUAGE_ENV, None)
        self.assertEqual(compute.saved_language(), "french")
        self.assertEqual(compute.apply_language(), "french")
        self.assertEqual(ns.current_language(), "french")

    def test_missing_or_unknown_language_means_english(self):
        cases = [{}, {"language": "klingon"}, {"language": 7}, {"language": ""}, {"language": "names"}]
        for settings in cases:
            with self.subTest(settings=settings):
                self.write(settings)
                os.environ[ns.LANGUAGE_ENV] = "german"   # a value inherited from the shell is replaced
                self.assertEqual(compute.saved_language(), "english")
                self.assertEqual(compute.apply_language(), "english")
                self.assertEqual(ns.current_language(), "english")
        os.remove(self.path)                          # no settings file at all
        compute._cache.clear()
        self.assertEqual(compute.apply_language(), "english")
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        compute._cache.clear()
        self.assertEqual(compute.saved_language(), "english")

    def test_unknown_name_is_refused_and_nothing_is_saved(self):
        ns.set_language("spanish")
        with self.assertRaises(ValueError):
            compute.save_language("klingon")
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(ns.current_language(), "spanish")

    def test_startup_applies_the_saved_language(self):
        self.write({"language": "spanish"})
        compute.startup_prompt(interactive=False)
        self.assertEqual(ns.current_language(), "spanish")
        self.write({"workers": 2, "language": "klingon"})
        out = io.StringIO()
        with mock.patch("builtins.input", return_value=""), redirect_stdout(out):
            compute.startup_prompt(interactive=True)
        self.assertEqual(ns.current_language(), "english")
        self.assertIn("'klingon' is not available", out.getvalue())

    def test_compute_screen_keeps_the_language(self):
        self.write({"workers": 2, "priority": "low", "language": "italian"})
        with mock.patch.object(compute, "describe_hardware"), \
                mock.patch("builtins.input", side_effect=["1", ""]), redirect_stdout(io.StringIO()):
            compute.configure()
        saved = self.read()
        self.assertEqual(saved["language"], "italian")
        self.assertEqual(saved["workers"], compute.presets()["light"])

    def test_choose_language_by_name_prefix_or_number(self):
        names = ns.languages()
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=["xx", "s", "0", "fr"]), redirect_stdout(out):
            self.assertEqual(compute.choose_language(), "french")
        self.assertEqual(self.read()["language"], "french")
        self.assertEqual(ns.current_language(), "french")
        self.assertIn("Type a number from 1", out.getvalue())
        with mock.patch("builtins.input", return_value=str(names.index("german") + 1)), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(compute.choose_language(), "german")
        self.assertEqual(self.read()["language"], "german")

    def test_enter_keeps_the_language_and_saves_nothing(self):
        ns.set_language("dutch")
        with mock.patch("builtins.input", return_value=""), redirect_stdout(io.StringIO()):
            self.assertIsNone(compute.choose_language())
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(ns.current_language(), "dutch")

    def test_worker_processes_inherit_the_language(self):
        compute.apply_language("italian")
        with ProcessPoolExecutor(max_workers=1) as pool:
            self.assertEqual(pool.submit(_language_in_worker).result(timeout=120), "italian")


class LanguageModelTests(unittest.TestCase):
    """set_language, current_language and default_ngram_path agree."""

    def setUp(self):
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_english_keeps_the_english_models(self):
        os.environ.pop(ns.LANGUAGE_ENV, None)
        self.assertEqual(ns.current_language(), "english")
        self.assertEqual(ns.default_ngram_path(), ns.DEFAULT_NGRAM_PATH)
        ns.set_language("English")
        self.assertEqual(ns.current_language(), "english")
        self.assertEqual(ns.default_ngram_path(), ns.DEFAULT_NGRAM_PATH)
        for size in (2, 3, 4, 5, 6):
            self.assertEqual(ns.default_ngram_path(size), ns.resolve_ngram_path(size))

    def test_every_other_language_defaults_to_its_5gram_model(self):
        names = ns.languages()
        self.assertEqual(names[0], "english")
        self.assertNotIn("names", names)
        for name in names[1:]:
            ns.set_language(name)
            self.assertEqual(ns.current_language(), name)
            self.assertEqual(ns.default_ngram_path(), ns.available_language_models()[name])
            self.assertEqual(ns.default_ngram_path(3), ns.available_language_models()[name])
            self.assertTrue(ns.default_ngram_path().is_file())


class SummaryTests(unittest.TestCase):
    def setUp(self):
        saved = dict(session._state)

        def restore():
            session._state.clear()
            session._state.update(saved)
        self.addCleanup(restore)

    def test_letter_text_counts_letters_as_before(self):
        for text in ("Attack at dawn, then RETREAT!", "Été chaud à Noël", "WKH TXLFN EURZQ IRA"):
            session.set_ciphertext(text)
            letters = sum(ch.isalpha() for ch in text)
            self.assertEqual(session.length_label(), f"{letters} letters")
            self.assertEqual(session.summary(200), f"{' '.join(text.split())} ({letters} letters)")

    def test_digits_and_signs_count_symbols(self):
        session.set_ciphertext(FIGARO_AD)
        self.assertEqual(len(symbols.tokenize(FIGARO_AD)), 36)          # 17 letters + 19 digits
        self.assertEqual(session.length_label(), "36 symbols")
        self.assertEqual(session.summary(10), "N — 1rc... (36 symbols)")
        session.set_ciphertext("4. 7. 24. 11.")                         # numbers standing for letters
        self.assertEqual(session.summary(), "4. 7. 24. 11. (4 symbols)")
        session.set_ciphertext("+x5pmh +xl5t4r")                       # a sign
        self.assertTrue(session.summary().endswith(f"({len(symbols.tokenize('+x5pmh +xl5t4r'))} symbols)"))

    def test_count_is_made_once_when_the_text_is_set(self):
        session.set_ciphertext("4. 7. 24. 11.")
        with mock.patch.object(symbols, "tokenize", side_effect=AssertionError("counted again")):
            self.assertEqual(session.summary(), "4. 7. 24. 11. (4 symbols)")
            self.assertEqual(session.length_label(), "4 symbols")

    def test_too_many_distinct_symbols_count_characters(self):
        text = " ".join(str(n) for n in range(300))
        session.set_ciphertext(text)
        self.assertEqual(session.length_label(), f"{len(text.replace(' ', ''))} characters")

    def test_clearing_the_text(self):
        session.set_ciphertext("abc 1")
        session.set_ciphertext(None)
        self.assertEqual((session.summary(), session.length_label()), ("", ""))


class FileReadingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name

    def file(self, name, data):
        path = os.path.join(self.directory, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def test_utf8_with_or_without_bom(self):
        for data in ("Café 4+".encode("utf-8"), codecs.BOM_UTF8 + "Café 4+".encode("utf-8")):
            self.assertEqual(session.read_text_file(self.file("u8.txt", data)), "Café 4+")

    def test_windows_1252_keeps_its_accents(self):
        out = io.StringIO()
        with redirect_stdout(out):
            text = session.read_text_file(self.file("ansi.txt", "Noël à 12 €".encode("cp1252")))
        self.assertEqual(text, "Noël à 12 €")
        self.assertIn("read as Windows-1252", out.getvalue())

    def test_utf16_with_bom(self):
        for encoding in ("utf-16", "utf-16-be"):
            data = "Café 12".encode(encoding)
            if encoding == "utf-16-be":
                data = codecs.BOM_UTF16_BE + data
            self.assertEqual(session.read_text_file(self.file("u16.txt", data)), "Café 12")

    def test_undecodable_file_is_refused(self):
        with self.assertRaises(UnicodeDecodeError):
            session.read_text_file(self.file("bad.txt", b"\x81\x8d\x8f\x90\x9d"))

    def test_read_text_loads_a_quoted_path(self):
        path = self.file("c.txt", "Noël 123\nDEF".encode("cp1252"))
        with mock.patch.object(session, "_original_input", side_effect=[f'"{path}"']), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(session.read_text(), "Noël 123\nDEF")

    def test_read_text_reports_a_bad_file_and_keeps_reading(self):
        bad = self.file("bad.txt", b"\x81\x81")
        out = io.StringIO()
        with mock.patch.object(session, "_original_input", side_effect=[bad, "XYZ 1", ""]), redirect_stdout(out):
            self.assertEqual(session.read_text(), "XYZ 1")
        self.assertIn("Save it as UTF-8", out.getvalue())


class LauncherTests(unittest.TestCase):
    """main.py: the L key, the other keys, the header and footer."""

    @classmethod
    def setUpClass(cls):
        original = builtins.input
        try:
            import main
        finally:
            builtins.input = original          # main installs the session hook at import
        cls.main = main

    def setUp(self):
        saved = dict(session._state)

        def restore():
            session._state.clear()
            session._state.update(saved)
        self.addCleanup(restore)
        session.set_ciphertext(None)
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)

    def press(self, *keys):
        main = self.main
        with mock.patch.object(main, "clear_screen"), mock.patch.object(main, "hide_cursor"), \
                mock.patch.object(main, "show_cursor"), mock.patch.object(main, "render_menu", return_value=0), \
                mock.patch.object(main, "get_key", side_effect=list(keys)):
            return main.select_menu_option(0)[0]

    def test_l_opens_the_language_screen_and_every_old_key_still_works(self):
        expected = {"l": "language", "L": "language", "p": "compute", "P": "compute", "c": "session",
                    "C": "session", "h": "help", "H": "help", "?": "help", "a": "about", "A": "about",
                    "q": "exit", "Q": "exit", "e": "exit", "E": "exit", "ESC": "exit"}
        for key, action in expected.items():
            self.assertEqual(self.press(key)[2], action, key)
        self.assertEqual(self.press("4", "4", "ENTER")[0], 44)
        self.assertEqual(self.press("ENTER"), self.main.NAV_ITEMS[0])

    def test_plain_menu_lists_and_accepts_l(self):
        out = io.StringIO()
        with mock.patch("builtins.input", return_value="l"), redirect_stdout(out):
            item = self.main.select_menu_option_plain()
        self.assertEqual(item[2], "language")
        self.assertIn("Language", out.getvalue())

    def test_language_screen_pauses_only_after_a_change(self):
        main = self.main
        for chosen, pauses in ((None, 0), ("french", 1)):
            with mock.patch.object(main, "clear_screen"), mock.patch.object(main, "pause") as pause, \
                    mock.patch.object(compute, "choose_language", return_value=chosen):
                main.edit_language()
            self.assertEqual(pause.call_count, pauses)

    def test_no_c_needed_names_only_grid_tools(self):
        grid = {item[2] for item in self.main.NAV_ITEMS}
        self.assertLessEqual(self.main.NO_C_NEEDED, grid)
        self.assertIn("running_key", self.main.NO_C_NEEDED)

    def render(self, columns):
        out = io.StringIO()
        with mock.patch.object(self.main, "terminal_size", return_value=(columns, 40)), \
                mock.patch.object(sys, "stdout", out):
            self.main.render_menu(0, "", 0)
        return [strip_ansi(line) for line in out.getvalue().split("\n")]

    def test_header_shows_the_language_and_lines_fit(self):
        ns.set_language("french")
        session.set_ciphertext(FIGARO_AD)
        for columns in (80, 100, 120, 140):
            with self.subTest(columns=columns):
                lines = self.render(columns)
                header = next(line for line in lines if "CIPHER CRACKER TOOLKIT" in line)
                self.assertIn("French", header)
                text_line = next(line for line in lines if "Ciphertext:" in line)
                self.assertIn("(36 symbols)", text_line)
                self.assertIn("L language", lines[-1])
                for line in (header, text_line, lines[-1]):
                    self.assertLessEqual(len(line), columns - 1, line)
        ns.set_language("english")
        header = next(line for line in self.render(120) if "CIPHER CRACKER TOOLKIT" in line)
        self.assertIn("Language: English", header)

    def test_footer_hint_fits_every_width(self):
        for columns in range(60, 201):
            for nav in ("↑↓←→ move", "↑↓ move"):
                for suggestions in (False, True):
                    hint = self.main.footer_hint(columns, nav, suggestions)
                    self.assertLessEqual(len(hint), columns - 2)
                    if columns >= 75:
                        self.assertTrue(hint.endswith("L language · H help · Q quit"), (columns, hint))
        widest = self.main.footer_hint(200, "↑↓←→ move", True)
        self.assertEqual(widest, "↑↓←→ move · PgUp/PgDn family · type a number · Enter open · C text · "
                                 "N next suggested · P compute · L language · H help · Q quit")


if __name__ == "__main__":
    unittest.main()
