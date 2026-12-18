"""Offline tests for the daily feature watch: dedup, scope, payout position, and lead refusal."""

import argparse
import contextlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("feature_watch", ROOT / "workflow/tools/feature-watch.py")
FW = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FW)

RSS = """<?xml version="1.0"?><rss><channel>
<item><title>New return_to parameter for customer account sign in</title>
<link>https://docs.example.com/changelog/return-to?utm=x</link><pubDate>{date}</pubDate>
<description>&lt;p&gt;Sign in now honors return_to.&lt;/p&gt;</description></item>
<item><title>Known feature already in business context</title>
<link>https://docs.example.com/changelog/known</link><pubDate>{date}</pubDate><description>x</description></item>
</channel></rss>"""
ATOM = """<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">
<entry><title>Customer account sign in now supports return_to parameter</title>
<link href="https://changelog.example.com/posts/return-to"/><published>{date}</published>
<summary>Same feature, merchant feed.</summary></entry></feed>"""


class FeatureWatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.tmp.name)
        self.p = root / "hunt/programs/demo"
        (self.p / "exploit").mkdir(parents=True)
        date = FW.now().isoformat()
        (root / "dev.xml").write_text(RSS.format(date=FW.now().strftime("%a, %d %b %Y %H:%M:%S +0000")))
        (root / "merchant.xml").write_text(ATOM.format(date=date))
        (self.p / "feature-watch.json").write_text(json.dumps({"feeds": [
            {"name": "dev", "url": (root / "dev.xml").as_uri()},
            {"name": "merchant", "url": (root / "merchant.xml").as_uri()}]}))
        (self.p / "business-context.md").write_text("see https://docs.example.com/changelog/known\n")
        (self.p / "scope.md").write_text("| `admin.example.com` | In Scope | Core |\n"
                                         "| `cdn.example.com` | Out of Scope | Non-Core |\n"
                                         "| `*.example.com` | In Scope | Non-Core |\n")
        (self.p / "chain-model.json").write_text(json.dumps(
            {"goals": [{"token": "session:identity@victim"}]}))
        self._root = FW.ROOT
        FW.ROOT = root

    def tearDown(self):
        FW.ROOT = self._root
        self.tmp.cleanup()

    def run_cmd(self, fn, **kw):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = fn(argparse.Namespace(program="demo", **kw))
        return code, out.getvalue()

    def lead_args(self, item, **over):
        args = dict(item=item, asset="accounts.example.com", goal="session:identity@victim",
                    position="unauthenticated", classes="open_redirect,auth_session",
                    observation="Customer account sign in accepts a return_to parameter after login",
                    first_probe="return_to to an external origin; control with a same-origin path")
        args.update(over)
        return args

    def test_fetch_dedups_known_and_cross_feed(self):
        _, out = self.run_cmd(FW.cmd_fetch)
        self.assertIn("new=1", out)
        self.assertIn("known=1", out)
        self.assertIn("duplicate=1", out)
        _, again = self.run_cmd(FW.cmd_fetch)
        self.assertIn("new=0", again)

    def test_lead_rejects_insider_position_and_out_of_scope_asset(self):
        self.run_cmd(FW.cmd_fetch)
        item = FW.read_jsonl(self.p / "watch/inbox.jsonl")[0]["id"]
        code, out = self.run_cmd(FW.cmd_lead, **self.lead_args(item, position="staff",
                                                               asset="cdn.example.com"))
        self.assertEqual(code, 1)
        self.assertIn("payout-model.md allows", out)
        self.assertIn("not an in-scope row", out)

    def test_lead_then_duplicate_is_refused(self):
        self.run_cmd(FW.cmd_fetch)
        item = FW.read_jsonl(self.p / "watch/inbox.jsonl")[0]["id"]
        code, out = self.run_cmd(FW.cmd_lead, **self.lead_args(item))
        self.assertEqual(code, 0, out)
        lead = FW.read_jsonl(self.p / "exploit/leads.jsonl")[0]
        self.assertEqual(lead["source"], "feature-watch")
        self.assertEqual(FW.read_jsonl(self.p / "watch/inbox.jsonl"), [])
        FW.append_jsonl(self.p / "watch/inbox.jsonl", {"id": "fw-other", "link": "x", "raw": "r",
                                                         "title": "t"})
        code, out = self.run_cmd(FW.cmd_lead, **self.lead_args("fw-other"))
        self.assertEqual(code, 1)
        self.assertIn("duplicate", out)


if __name__ == "__main__":
    unittest.main()
