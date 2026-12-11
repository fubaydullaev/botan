# SPDX-License-Identifier: BSD-2-Clause
import os
from pathlib import Path
import sys
import tempfile
import unittest
import ozmst


class OzmstCiFailureTest(unittest.TestCase):
    def test_text_fixture_copy_preserves_binary_and_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target = root / "source", root / "copy"
            source.mkdir()
            (source / "test.vec").write_bytes(b"In = AA\r\nOut = BB\r\n")
            (source / "test.der").write_bytes(b"binary\r\nbytes")
            records = ozmst.copy_data(source, target)
            self.assertEqual(b"In = AA\nOut = BB\n", (target / "test.vec").read_bytes())
            self.assertEqual(b"In = AA\r\nOut = BB\r\n", (source / "test.vec").read_bytes())
            self.assertEqual((source / "test.der").read_bytes(), (target / "test.der").read_bytes())
            self.assertTrue(records["test.vec"]["crlf_normalized"])
            self.assertFalse(records["test.der"]["crlf_normalized"])

    def test_empty_missing_and_zero_assertion_suites_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for text in ('<testsuites tests="0" failures="0"/>',
                         '<testsuites tests="1" failures="0"><testsuite name="ozmst" tests="1" failures="0">'
                         '<testcase name="empty" assertions="0"/></testsuite></testsuites>'):
                (root / "report.xml").write_text(text)
                with self.assertRaises(ValueError):
                    ozmst.read_report(root, ["ozmst"])

    def test_failed_or_skipped_cases_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for tag in ("failure", "skipped", "error"):
                (root / "report.xml").write_text('<testsuites tests="1" failures="0">'
                    '<testsuite name="ozmst" tests="1" failures="0">'
                    '<testcase name="claimed" assertions="6000"><'+tag+'/></testcase>'
                    '</testsuite></testsuites>')
                with self.assertRaises(ValueError):
                    ozmst.read_report(root, ["ozmst"])

    def test_modes_do_not_substitute_for_block_cipher_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            modes = ''.join('<testcase name="AES-'+str(bits)+suffix+'" assertions="1"/>'
                            for bits in (128,192,256) for suffix in ('/CBC','/CFB'))
            (root / "report.xml").write_text('<testsuites tests="7" failures="0">'
                '<testsuite name="block_ciphers" tests="1" failures="0">'
                '<testcase name="GOST" assertions="6000"/></testsuite>'
                '<testsuite name="cipher_modes" tests="6" failures="0">'+modes+'</testsuite></testsuites>')
            with self.assertRaisesRegex(ValueError, "AES block regression"):
                ozmst.read_report(root, ["block_ciphers","cipher_modes"])

    def test_old_signature_case_does_not_replace_domain_admissibility(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "report.xml").write_text('<testsuites tests="1" failures="0">'
                '<testsuite name="ozmst286_alg2" tests="1" failures="0">'
                '<testcase name="old signature checks" assertions="6000"/></testsuite></testsuites>')
            with self.assertRaisesRegex(ValueError, "domain admissibility"):
                ozmst.read_report(root, ["ozmst286_alg2"])

    def test_domain_case_does_not_replace_bounded_rng(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "report.xml").write_text('<testsuites tests="1" failures="0">'
                '<testsuite name="ozmst286_alg2" tests="1" failures="0">'
                '<testcase name="OZMST286 algorithm 2 domain admissibility" assertions="6000"/>'
                '</testsuite></testsuites>')
            with self.assertRaisesRegex(ValueError, "bounded scalar RNG"):
                ozmst.read_report(root, ["ozmst286_alg2"])

    def test_old_registration_cases_do_not_replace_odd_prime_registration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "report.xml").write_text('<testsuites tests="1" failures="0">'
                '<testsuite name="ec_group_registration" tests="1" failures="0">'
                '<testcase name="old registration checks" assertions="6000"/>'
                '</testsuite></testsuites>')
            with self.assertRaisesRegex(ValueError, "odd-prime registration"):
                ozmst.read_report(root, ["ec_group_registration"])

    def test_rng_case_does_not_replace_generic_cofactor_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "report.xml").write_text('<testsuites tests="2" failures="0">'
                '<testsuite name="ozmst286_alg2" tests="2" failures="0">'
                '<testcase name="OZMST286 algorithm 2 domain admissibility" assertions="6000"/>'
                '<testcase name="OZMST286 algorithm 2 bounded scalar RNG" assertions="1"/>'
                '</testsuite></testsuites>')
            with self.assertRaisesRegex(ValueError, "generic cofactor backend"):
                ozmst.read_report(root, ["ozmst286_alg2"])

    def test_old_registration_does_not_replace_modern_cofactor_api(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "report.xml").write_text('<testsuites tests="1" failures="0">'
                '<testsuite name="ec_group_registration" tests="1" failures="0">'
                '<testcase name="EC_Group odd-prime registration" assertions="6000"/>'
                '</testsuite></testsuites>')
            with self.assertRaisesRegex(ValueError, "explicit cofactor registration"):
                ozmst.read_report(root, ["ec_group_registration"])

    def test_registration_does_not_replace_cofactor_ecdh(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "report.xml").write_text('<testsuites tests="2" failures="0">'
                '<testsuite name="ec_group_registration" tests="2" failures="0">'
                '<testcase name="EC_Group odd-prime registration" assertions="6000"/>'
                '<testcase name="EC_Group explicit cofactor registration" assertions="1"/>'
                '</testsuite></testsuites>')
            with self.assertRaisesRegex(ValueError, "generic cofactor ECDH"):
                ozmst.read_report(root, ["ec_group_registration"])

    def test_real_failed_child_is_not_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root, records = Path(directory), []
            with self.assertRaises(RuntimeError):
                ozmst.run([sys.executable, "-c", 'print("all tests ok"); raise SystemExit(3)'],
                          root, root, "bad-child", records, os.environ.copy())
            self.assertEqual(3, records[0]["exit_code"])


if __name__ == "__main__":
    unittest.main()
