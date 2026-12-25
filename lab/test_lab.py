import csv
import os
import tempfile
import unittest

import cef
import evidence
import shift


def tickets(cases, **change):
    f = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="")
    w = csv.DictWriter(f, shift.FIELDS)
    w.writeheader()
    for c in cases:
        w.writerow({"host": c.host, "verdict": c.verdict, "severity": c.severity, "escalate": c.escalate,
                    "summary": "one two three four five six seven eight", **change})
    f.close()
    return f.name


class ShiftTest(unittest.TestCase):
    def test_every_shift_is_fair(self):
        for n in range(300):
            cases = shift.build(n)
            self.assertEqual(len({c.host for c in cases}), 10, n)
            self.assertGreaterEqual(sum(c.verdict == "tp" for c in cases), 5, n)
            self.assertGreaterEqual(sum(c.verdict == "fp" for c in cases), 3, n)

    def test_same_number_gives_same_shift(self):
        self.assertEqual(shift.timeline(5), shift.timeline(5))
        self.assertNotEqual(shift.timeline(5), shift.timeline(6))

    def test_grading(self):
        cases = shift.build(1)
        self.assertEqual(shift.grade(1, tickets(cases)), 10)
        self.assertEqual(shift.grade(1, tickets(cases[:3])), 3)
        self.assertEqual(shift.grade(1, tickets(cases, summary="bad")), 0)
        self.assertEqual(shift.grade(1, tickets(cases, verdict="tp", severity="high")), sum(c.verdict == "tp" and c.severity != "low" for c in cases))


class CefTest(unittest.TestCase):
    def test_escaping_and_severity(self):
        line = cef.line({"timestamp": "2026-01-01T00:00:00.000+0000", "rule": {"id": "1", "level": 15, "description": "a|b"},
                         "data": {"src_ip": "192.0.2.1", "host": "h", "account": "u", "command": "x=1\\y"}})
        self.assertTrue(line.startswith("CEF:0|Wazuh|Wazuh|4.14|1|a\\|b|10|"))
        self.assertIn("src=192.0.2.1", line)
        self.assertIn("cs1=x\\=1\\\\y", line)


class EvidenceTest(unittest.TestCase):
    def test_answers_can_be_found_in_the_image(self):
        import subprocess
        for n in (1, 2, 3):
            t = evidence.truth(n)
            img = os.path.join(tempfile.mkdtemp(), "image.dd")
            evidence.build(n, img)
            listing = subprocess.run(["fls", "-r", "-p", img], check=True, capture_output=True, text=True).stdout
            row = next(l for l in listing.splitlines() if t["deleted_file"] in l)
            self.assertIn("*", row)
            inode = row.split("*")[1].split(":")[0].split("(")[0].strip()
            text = subprocess.run(["icat", img, inode], check=True, capture_output=True, text=True).stdout
            self.assertIn(t["access_code"], text)
            self.assertIn(t["persistence_file"][1:], listing)
            self.assertIn(t["disguised_file"][1:], listing)


if __name__ == "__main__":
    unittest.main()
