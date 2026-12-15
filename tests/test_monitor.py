import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

from monitor import DEFAULT_RULES, Detector, Scanner, load_rules, main


def ssh(minute, second=0, ip="192.0.2.10"):
    return (f"2026-01-01T10:{minute:02d}:{second:02d}Z lab sshd[23]: "
            f"Failed password for invalid user private-demo from {ip} port 12345 ssh2\n")


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.detector = Detector(DEFAULT_RULES, threshold=3, window=60)
        self.scanner = Scanner(self.root, self.detector, ["*.log"], max_file_bytes=100000)

    def write(self, content, name="auth.log"):
        p = self.root / name
        p.write_text(content)
        return p

    def scan(self, follow=False):
        with contextlib.redirect_stderr(io.StringIO()):
            return list(self.scanner.scan(follow))

    def test_correlation_and_privacy(self):
        self.write(ssh(0) + ssh(0, 30) + ssh(1) + ssh(1, 1))
        alerts = self.scan()
        high = [a for a in alerts if a["rule_id"] == "SSH002"]
        self.assertEqual(len(high), 1)
        self.assertEqual(high[0]["count"], 3)
        self.assertEqual(high[0]["src_ip"], "192.0.2.10")
        self.assertNotIn("private-demo", json.dumps(alerts))

    def test_window_and_ip(self):
        self.write(ssh(0) + ssh(1, 1) + ssh(1, 30, "192.0.2.11") + ssh(2, 2))
        self.assertFalse(any(a["rule_id"] == "SSH002" for a in self.scan()))

    def test_no_timestamp_no_correlation(self):
        msg = ssh(0).split(" ", 1)[1]
        self.write(msg * 4)
        alerts = self.scan()
        self.assertEqual([a["rule_id"] for a in alerts], ["SSH001"] * 4)
        self.assertIsNone(alerts[0]["event_time"])

    def test_out_of_order_does_not_trigger(self):
        self.write(ssh(2) + ssh(1, 59) + ssh(2, 1))
        self.assertFalse(any(a["rule_id"] == "SSH002" for a in self.scan()))

    def test_literal_case_insensitivity_and_no_raw_content(self):
        self.write("UNAUTHORIZED \x1b[31mACCESS <sensitive>\n")
        alerts = self.scan()
        self.assertEqual(alerts[0]["rule_id"], "LOG002")
        self.assertNotIn("sensitive", json.dumps(alerts))

    def test_follow_only_new_lines_and_partial(self):
        p = self.write(ssh(0))
        self.assertEqual(len(self.scan(True)), 1)
        self.assertEqual(self.scan(True), [])
        with p.open("a") as f:
            f.write(ssh(0, 30)[:-1])
        self.assertEqual(self.scan(True), [])
        with p.open("a") as f:
            f.write("\n" + ssh(1))
        self.assertEqual([a["rule_id"] for a in self.scan(True)],
                         ["SSH001", "SSH001", "SSH002"])
        self.assertEqual(self.scan(True), [])

    def test_rotation(self):
        p = self.write(ssh(0))
        self.scan(True)
        p.rename(self.root / "auth.old")
        self.write(ssh(1))
        self.assertEqual(len(self.scan(True)), 1)
        self.assertEqual(self.scan(True), [])

    def test_truncation_resets_correlation(self):
        p = self.write(ssh(0) + ssh(0, 1))
        self.scan(True)
        p.write_text(ssh(0, 2))
        self.assertEqual([a["rule_id"] for a in self.scan(True)], ["SSH001"])

    def test_symlink_and_fifo_ignored(self):
        with tempfile.TemporaryDirectory() as other:
            outside = Path(other) / "outside.log"
            outside.write_text("malicious activity\n")
            (self.root / "link.log").symlink_to(outside)
            (self.root / "linked-dir").symlink_to(other, target_is_directory=True)
            os.mkfifo(self.root / "pipe.log")
            self.assertEqual(self.scan(), [])

    def test_file_size_limit(self):
        self.write("unauthorized access\n" * 10000)
        self.assertEqual(self.scan(), [])

    def test_long_line_and_invalid_utf8(self):
        (self.root / "auth.log").write_bytes(
            b"a" * 20000 + b" malicious activity\n" +
            b"\xff malicious activity\n" + b"\x00 malicious activity\n"
            + b"unauthorized access\n")
        self.assertEqual([a["rule_id"] for a in self.scan()], ["LOG002"])

    def test_custom_rules_and_invalid_config(self):
        p = self.root / "rules.json"
        p.write_text(json.dumps([{"id":"CUSTOM1","contains":"error","severity":"low"}]))
        self.detector = Detector(load_rules(p))
        self.scanner.detector = self.detector
        self.write("ERROR\n")
        self.assertEqual(self.scan()[0]["rule_id"], "CUSTOM1")
        p.write_text(json.dumps([{"id":"SSH001","contains":"error","severity":"low"}]))
        with self.assertRaises(ValueError):
            load_rules(p)

    def test_ipv6(self):
        self.write(ssh(0, ip="2001:db8::1"))
        self.assertEqual(self.scan()[0]["src_ip"], "2001:db8::1")

    def test_cli_json_lines(self):
        self.write("malicious activity\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["--root", str(self.root)]), 0)
        self.assertEqual(json.loads(out.getvalue())["rule_id"], "LOG003")


if __name__ == "__main__":
    unittest.main()
