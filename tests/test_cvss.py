import unittest

from reportiq import cvss


class CVSSScoreTests(unittest.TestCase):
    # Reference scores published by FIRST / NVD for well-known vectors.
    VECTORS = {
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "Critical"),
        "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": (10.0, "Critical"),
        "AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": (9.9, "Critical"),
        "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": (8.8, "High"),
        "AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H": (7.8, "High"),
        "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "Medium"),
        "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": (6.5, "Medium"),
        "AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N": (3.7, "Low"),
        "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": (0.0, "Informational"),
    }

    def test_reference_vectors(self):
        for vector, (score, severity) in self.VECTORS.items():
            with self.subTest(vector=vector):
                result = cvss.calculate(vector)
                self.assertEqual(result.base_score, score)
                self.assertEqual(result.severity, severity)

    def test_prefix_is_accepted_and_normalised(self):
        result = cvss.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertTrue(result.vector.startswith("CVSS:3.1/AV:N"))
        self.assertEqual(result.base_score, 9.8)

    def test_metric_order_does_not_matter(self):
        a = cvss.calculate("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        b = cvss.calculate("A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N")
        self.assertEqual(a.base_score, b.base_score)

    def test_severity_boundaries(self):
        self.assertEqual(cvss.severity_for(0.1), "Low")
        self.assertEqual(cvss.severity_for(3.9), "Low")
        self.assertEqual(cvss.severity_for(4.0), "Medium")
        self.assertEqual(cvss.severity_for(6.9), "Medium")
        self.assertEqual(cvss.severity_for(7.0), "High")
        self.assertEqual(cvss.severity_for(8.9), "High")
        self.assertEqual(cvss.severity_for(9.0), "Critical")

    def test_roundup_spec_examples(self):
        self.assertEqual(cvss._roundup(4.02), 4.1)
        self.assertEqual(cvss._roundup(4.00), 4.0)


class CVSSValidationTests(unittest.TestCase):
    def test_rejects_bad_input(self):
        bad = [
            "",
            "garbage",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",                  # missing A
            "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",              # bad value
            "AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",         # duplicate
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",          # unsupported metric
            "CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",     # wrong version
        ]
        for vector in bad:
            with self.subTest(vector=vector):
                with self.assertRaises(cvss.CVSSError):
                    cvss.calculate(vector)


if __name__ == "__main__":
    unittest.main()
