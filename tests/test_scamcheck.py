import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from scamcheck.cli import main
from scamcheck.engine import LIMIT, NOTE, analyze, band_for

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
PACKAGE = ROOT / "scamcheck"


def fired(text):
    return {f.rule for f in analyze(text).findings}


def run(argv, data=b"", ):
    """Run main() in process with the given stdin bytes. Return (code, out, err)."""
    stdin = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8")
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, stdin=stdin, stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


EMAIL_BAD = (
    "From: Acme Support <help@example.com>\nReply-To: <billing@example.net>\n"
    "Subject: Hello\n\nHi Sam,\nSee [www.example.com/statement](https://portal.example.net/login)\n"
)
EMAIL_GOOD = (
    "From: Acme Support <help@example.com>\nReply-To: <help@example.com>\n"
    "Subject: Hello\n\nHi Sam,\nSee [www.example.com/statement](https://www.example.com/statement)\n"
)

# (rule, text that must fire it, text that must not fire it)
CASES = [
    ("SCM001", "Please act now to keep your seat.", "Please take your time with this."),
    ("SCM002", "We will send police to make an arrest.", "We will send a friendly note."),
    ("SCM003", "Buy 4 gift cards at the store.", "Buy 4 apples at the store."),
    ("SCM004", "Read me the verification code.", "Read me the story."),
    ("SCM005", "Please install our software so we can help.", "Please install the shelf on the wall."),
    ("SCM006", "Do not tell anyone about this.", "Please tell everyone about the picnic."),
    ("SCM007", "You have won a prize in a lottery.", "You have a lunch plan for Friday."),
    ("SCM008", "Your bank says act now.", "Your bank sent a plain statement."),
    ("SCM009", "Visit https://192.168.4.7/login today.", "Visit https://www.example.com/login today."),
    ("SCM010", EMAIL_BAD, EMAIL_GOOD),
    ("SCM011", "Please call 555-0142 now.", "Please call me tomorrow."),
    ("SCM012", EMAIL_BAD, EMAIL_GOOD),
    ("SCM013", "Open the file invoice.pdf.exe now.", "Open the file invoice.pdf today."),
    ("SCM014", "Dear customer, hello.", "Dear Sam, hello."),
]


def _make_case_tests():
    for rule, yes, no in CASES:
        def positive(self, rule=rule, yes=yes):
            self.assertIn(rule, fired(yes))

        def negative(self, rule=rule, no=no):
            self.assertNotIn(rule, fired(no))

        setattr(RuleTests, f"test_{rule}_positive", positive)
        setattr(RuleTests, f"test_{rule}_negative", negative)


class RuleTests(unittest.TestCase):
    def test_link_rule_variants(self):
        for url in ("https://xn--abc.example/x", "https://a.b.c.d.example/x",
                    "https://my-bank-login-now.example/x", "https://acmeb0nk.example/x",
                    "https://user@example.com@evil.example/x", "https://bit.ly/abc123",
                    "https://short.example/x"):
            with self.subTest(url=url):
                self.assertIn("SCM009", fired(f"Go to {url} now"))

    def test_scm010_needs_raw_email(self):
        text = "See [www.example.com/a](https://portal.example.net/login)"
        self.assertNotIn("SCM010", fired(text))

    def test_scm011_needs_a_number(self):
        self.assertNotIn("SCM011", fired("Call the clinic."))


_make_case_tests()


class ScoringTests(unittest.TestCase):
    def test_band_none(self):
        r = analyze("See you at lunch.")
        self.assertEqual((r.band, r.score), ("none", 0))

    def test_band_some(self):
        r = analyze("Please act now.")
        self.assertEqual((r.band, r.score), ("some", 2))

    def test_band_many(self):
        r = analyze("Act now and buy gift cards.")
        self.assertEqual((r.band, r.score), ("many", 5))

    def test_weight3_forces_some(self):
        self.assertEqual(analyze("Buy a gift card.").band, "some")
        self.assertEqual(band_for(0, has_weight3=True), "some")

    def test_scm008_does_not_fire_alone(self):
        self.assertNotIn("SCM008", fired("Please contact tech support at the bank."))
        r = analyze("Your bank says hello.")
        self.assertEqual(r.score, 0)


class SampleTests(unittest.TestCase):
    def setUp(self):
        self.expected = json.loads((SAMPLES / "expected.json").read_text(encoding="utf-8"))

    def test_samples_match_expected(self):
        self.assertEqual(len(self.expected), 12)
        for name, rules in self.expected.items():
            with self.subTest(sample=name):
                text = (SAMPLES / name).read_text(encoding="utf-8")
                self.assertEqual(sorted(fired(text)), sorted(rules))
        on_disk = {p.name for p in SAMPLES.glob("*.txt")}
        self.assertEqual(on_disk, set(self.expected))

    def test_clean_samples_exit_zero(self):
        clean = [n for n, r in self.expected.items() if not r]
        self.assertEqual(len(clean), 5)
        for name in clean:
            with self.subTest(sample=name):
                code, out, err = run(["check", str(SAMPLES / name)])
                self.assertEqual(code, 0)


class OutputTests(unittest.TestCase):
    def test_json_has_keys(self):
        code, out, err = run(["check", "--format", "json"], b"Act now. Buy gift cards.")
        data = json.loads(out)
        self.assertEqual(set(data), {"band", "score", "findings", "advice", "note"})
        self.assertEqual(set(data["findings"][0]), {"rule", "weight", "title", "why", "snippet"})
        self.assertEqual(code, 1)

    def test_no_snippets_hides_message_text(self):
        data = (SAMPLES / "gift-card-grandchild.txt").read_bytes()
        _, with_json, _ = run(["check", "--format", "json"], data)
        snippets = [f["snippet"] for f in json.loads(with_json)["findings"]]
        self.assertTrue(snippets)
        for fmt in ("text", "json"):
            _, out, _ = run(["check", "--no-snippets", "--format", fmt], data)
            for s in snippets:
                self.assertNotIn(s, out)
            self.assertNotIn("Found:", out)
            self.assertNotIn("Grandma", out)
            self.assertNotIn("snippet", out)

    def test_note_always_present_and_wording(self):
        texts = [b"", b"Hello Pat.", b"Act now.", (SAMPLES / "gift-card-grandchild.txt").read_bytes()]
        for data in texts:
            for fmt in ("text", "json"):
                _, out, _ = run(["check", "--format", fmt], data)
                text = " ".join(out.split())
                self.assertIn(NOTE, text if fmt == "text" else json.loads(out)["note"])
                # the word "safe" may appear only inside the note
                self.assertNotIn("safe", text.replace(NOTE, "").lower().replace(
                    " ".join(NOTE.split()), ""))
                self.assertNotIn("this is a scam", text.lower())

    def test_rules_explain_demo_wording(self):
        _, rules, _ = run(["rules"])
        _, rules_json, _ = run(["rules", "--format", "json"])
        self.assertEqual(len(json.loads(rules_json)), 14)
        code, explain, _ = run(["explain", "scm003"])
        self.assertEqual(code, 0)
        self.assertIn("SCM003", explain)
        self.assertEqual(run(["explain", "SCM999"])[0], 2)
        _, demo, _ = run(["demo"])
        self.assertIn("12 samples checked. No warning signs does not mean a message is safe.", demo)
        for text in (rules, explain, demo):
            self.assertNotIn("this is a scam", text.lower())
            flat = " ".join(text.split()).replace(NOTE, "")
            self.assertNotIn("safe", flat.replace("does not mean a message is safe", "").lower())


class PrivacyTests(unittest.TestCase):
    BANNED = {"socket", "urllib", "http", "ssl", "smtplib", "ftplib", "requests", "subprocess"}

    def test_no_network_imports(self):
        for path in PACKAGE.glob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                else:
                    continue
                for name in names:
                    with self.subTest(file=path.name, name=name):
                        self.assertNotIn(name.split(".")[0], self.BANNED)

    def test_source_has_no_network_words(self):
        for path in PACKAGE.rglob("*"):
            if path.is_file() and path.suffix in (".py", ".txt"):
                text = path.read_text(encoding="utf-8").lower()
                for word in ("socket", "urllib", "requests"):
                    self.assertNotIn(word, text, f"{word} found in {path.name}")

    def test_check_writes_no_file_and_stderr_empty(self):
        with tempfile.TemporaryDirectory() as work, tempfile.TemporaryDirectory() as tmp:
            sample = Path(work) / "m.txt"
            sample.write_text("Act now and buy gift cards.", encoding="utf-8")
            env = dict(os.environ, TMP=tmp, TEMP=tmp, TMPDIR=tmp,
                       PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
            before = (sorted(os.listdir(tmp)), sorted(os.listdir(work)))
            proc = subprocess.run([sys.executable, "-m", "scamcheck", "check", str(sample)],
                                  cwd=tmp, env=env, capture_output=True, text=True)
            after = (sorted(os.listdir(tmp)), sorted(os.listdir(work)))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, "")
            self.assertIn("warning signs", proc.stdout)
            self.assertEqual(before, after)


class LimitTests(unittest.TestCase):
    def test_oversize_exits_2(self):
        code, out, err = run(["check"], b"a" * (LIMIT + 1))
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("100 KB", err)
        self.assertNotIn("aaaa", err)

    def test_exactly_at_limit_is_read(self):
        code, _, _ = run(["check"], b"a" * LIMIT)
        self.assertEqual(code, 0)

    def test_long_odd_input_is_fast(self):
        import time
        for unit in ("a", "[", "<a ", "a.", "call "):
            text = (unit * LIMIT)[:LIMIT]
            start = time.time()
            analyze(text)
            self.assertLess(time.time() - start, 5, f"slow on {unit!r}")

    def test_empty_input(self):
        code, out, err = run(["check", "--format", "json"], b"")
        data = json.loads(out)
        self.assertEqual((code, data["band"], data["score"], data["note"]), (0, "none", 0, NOTE))
        self.assertEqual(err, "")

    def test_bad_utf8_and_missing_file_exit_2(self):
        self.assertEqual(run(["check"], b"\xff\xfe\xfa")[0], 2)
        self.assertEqual(run(["check", str(ROOT / "no-such-file.txt")])[0], 2)

    def test_out_file_holds_only_report(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "report.json"
            code, out, _ = run(["check", "--format", "json", "--out", str(target)], b"Act now.")
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["band"], "some")
            self.assertNotIn("Act now", out)


if __name__ == "__main__":
    unittest.main()
