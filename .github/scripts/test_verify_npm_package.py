#!/usr/bin/env python3
# Copyright 2026 Encypher Corporation
# SPDX-License-Identifier: Apache-2.0


import base64
import hashlib
import importlib.util
import unittest
from pathlib import Path

_PATH = Path(__file__).with_name("verify_npm_package.py")
_SPEC = importlib.util.spec_from_file_location("verify_npm_package", _PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_MODULE)
verify_package = _MODULE.verify_package

TARBALL = b"packed browser package"
INTEGRITY = "sha512-" + base64.b64encode(hashlib.sha512(TARBALL).digest()).decode("ascii")
SHASUM = hashlib.sha1(TARBALL).hexdigest()


def record(version="1.2.3", **dist):
    return {"version": version, "dist": dist}


class VerifyNpmPackageTests(unittest.TestCase):
    def test_record_answer_matches(self):
        verify_package(record(integrity=INTEGRITY, shasum=SHASUM), TARBALL, "1.2.3")

    def test_npm_12_array_answer_matches(self):
        verify_package([record(integrity=INTEGRITY, shasum=SHASUM)], TARBALL, "1.2.3")

    def test_integrity_without_shasum_matches(self):
        verify_package(record(integrity=INTEGRITY), TARBALL, "1.2.3")

    def test_matching_shasum_without_integrity_fails(self):
        for answer in (record(shasum=SHASUM), [record(shasum=SHASUM)]):
            with self.assertRaisesRegex(ValueError, "integrity mismatch"):
                verify_package(answer, TARBALL, "1.2.3")

    def test_malformed_digest_beside_a_matching_one_fails(self):
        for malformed in ([], {}, "", 0, False):
            with self.assertRaisesRegex(ValueError, "integrity mismatch"):
                verify_package(record(integrity=malformed, shasum=SHASUM), TARBALL, "1.2.3")
            with self.assertRaisesRegex(ValueError, "shasum mismatch"):
                verify_package(record(integrity=INTEGRITY, shasum=malformed), TARBALL, "1.2.3")

    def test_other_bytes_under_the_same_version_fail(self):
        with self.assertRaisesRegex(ValueError, "integrity mismatch"):
            verify_package([record(integrity=INTEGRITY, shasum=SHASUM)], b"other bytes", "1.2.3")

    def test_matching_integrity_does_not_excuse_a_wrong_shasum(self):
        with self.assertRaisesRegex(ValueError, "shasum mismatch"):
            verify_package(record(integrity=INTEGRITY, shasum="0" * 40), TARBALL, "1.2.3")

    def test_wrong_version_fails(self):
        with self.assertRaisesRegex(ValueError, "unexpected version"):
            verify_package(record(version="1.2.4", integrity=INTEGRITY), TARBALL, "1.2.3")

    def test_record_without_digests_fails(self):
        with self.assertRaisesRegex(ValueError, "integrity mismatch"):
            verify_package(record(), TARBALL, "1.2.3")

    def test_several_or_no_records_fail(self):
        for answer in ([], [record(integrity=INTEGRITY), record(integrity=INTEGRITY)]):
            with self.assertRaisesRegex(ValueError, "version records"):
                verify_package(answer, TARBALL, "1.2.3")

    def test_non_record_answer_fails(self):
        with self.assertRaisesRegex(ValueError, "expected a version record"):
            verify_package("1.2.3", TARBALL, "1.2.3")


if __name__ == "__main__":
    unittest.main()
