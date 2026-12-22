"""Conversion check: the Defender XDR exemption for signature fields must not hide a misspelled field.

Runs in the sigma-validator image, because it needs sigma-cli:
  docker compose run --rm --entrypoint python3 -v "$PWD/sigma:/work:ro" -w /work sigma-convert -B test_convert_exemption.py
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest

import sigma_validate

RULE = """title: Control rule
id: 11111111-2222-4333-8444-555555555555
status: test
logsource:
  product: windows
  category: {category}
detection:
  selection:
    {selection}
  other:
    {other}
  condition: selection and other
"""


def convert(selection, other, category="image_load"):
    """Status of the Defender XDR conversion of one rule: PASS, SKIP or FAIL."""
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, "control.yml"), "w", encoding="utf-8") as handle:
            handle.write(RULE.format(selection=selection, other=other, category=category))
        sigma_validate.RULES_DIR = folder
        sigma_validate.OUTPUT_DIR = os.path.join(folder, "out")
        sigma_validate.TARGETS = [("microsoft-xdr-kql", "kusto", ["microsoft_xdr"])]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = sigma_validate.mode_convert()
        status = out.getvalue().split()[0]
        assert code == (1 if status == "FAIL" else 0), out.getvalue()
        return status


class SignatureFieldExemption(unittest.TestCase):
    IMAGE = r"ImageLoaded|endswith: '\unbcl.dll'"

    def test_signature_fields_are_skipped(self):
        self.assertEqual(convert(self.IMAGE, "Signed: 'false'"), "SKIP")
        self.assertEqual(convert(self.IMAGE, "SignatureStatus: [Invalid, Revoked]"), "SKIP")

    def test_supported_fields_convert(self):
        self.assertEqual(convert(self.IMAGE, r"Image|endswith: '\rollback.exe'"), "PASS")

    def test_misspelled_signature_field_fails(self):
        for field in ("Singed", "signed", "SignatureState", "SignedBy"):
            with self.subTest(field=field):
                self.assertEqual(convert(self.IMAGE, f"{field}: 'false'"), "FAIL")

    def test_misspelled_field_beside_a_signature_field_fails(self):
        self.assertEqual(convert("ImageLoadd|endswith: x.dll", "Signed: 'false'"), "FAIL")
        self.assertEqual(convert("Signed: 'false'", "ImageLoadd|endswith: x.dll"), "FAIL")
        self.assertEqual(convert("Signed: 'false'", "- ImageLoadd: x.dll\n    - Image: y.exe"), "FAIL")

    def test_other_tables_are_not_exempt(self):
        self.assertEqual(convert("TargetFilename|endswith: x.dll", "Signed: 'false'", "file_event"), "FAIL")


if __name__ == "__main__":
    sys.exit(unittest.main())
