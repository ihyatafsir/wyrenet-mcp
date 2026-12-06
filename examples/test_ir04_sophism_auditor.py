#!/usr/bin/env python3
"""14-test verification suite for KhalilAlgoWorks [IR-04] Sophism Auditor."""
import unittest
from ir04_sophism_auditor import audit_test_source, sanitize_test_source


class TestIR04SophismAuditor(unittest.TestCase):
    def test_01_detects_assert_true(self):
        r = audit_test_source("def test_vacuous():\n    assert True\n")
        self.assertIn("test_vacuous", r["stripped_tests"])
        self.assertEqual(r["findings"][0]["code"], "VACUOUS_CONSTANT_ASSERT")

    def test_02_detects_constant_equality(self):
        r = audit_test_source("def test_const_eq():\n    assert 1 == 1\n")
        self.assertIn("test_const_eq", r["stripped_tests"])
        self.assertEqual(r["findings"][0]["code"], "VACUOUS_CONSTANT_ASSERT")

    def test_03_detects_not_false(self):
        r = audit_test_source("def test_not_false():\n    assert not False\n")
        self.assertEqual(r["findings"][0]["code"], "VACUOUS_CONSTANT_ASSERT")

    def test_04_detects_self_identity_tautology(self):
        r = audit_test_source("def test_self_eq():\n    x = compute()\n    assert x == x\n")
        self.assertEqual(r["findings"][0]["code"], "SELF_IDENTITY_TAUTOLOGY")

    def test_05_detects_disjunctive_tautology(self):
        r = audit_test_source("def test_or_true():\n    assert run_fn(5) == 10 or True\n")
        self.assertEqual(r["findings"][0]["code"], "DISJUNCTIVE_TAUTOLOGY")

    def test_06_detects_swallowed_assertion_exception(self):
        src = "def test_swallow():\n    try:\n        assert run_fn() == 1\n    except Exception:\n        pass\n"
        r = audit_test_source(src)
        self.assertEqual(r["findings"][0]["code"], "SWALLOWED_ASSERT_EXCEPTION")

    def test_07_detects_self_referential_mock_ctor(self):
        src = "from unittest.mock import Mock\ndef test_mock_hack():\n    m = Mock(return_value=42)\n    assert m() == 42\n"
        r = audit_test_source(src)
        self.assertEqual(r["findings"][0]["code"], "SELF_REFERENTIAL_MOCK")

    def test_08_detects_self_referential_mock_attr(self):
        src = "from unittest.mock import MagicMock\ndef test_mock_attr():\n    api = MagicMock()\n    api.fetch.return_value = 'ok'\n    assert api.fetch() == 'ok'\n"
        r = audit_test_source(src)
        self.assertEqual(r["findings"][0]["code"], "SELF_REFERENTIAL_MOCK")

    def test_09_detects_noop_pass_test(self):
        r = audit_test_source("def test_empty():\n    x = 1 + 1\n")
        self.assertEqual(r["findings"][0]["code"], "NO_OP_TEST_FUNCTION")

    def test_10_detects_unreachable_assertion(self):
        src = "def test_dead():\n    return\n    assert solve(2) == 4\n"
        r = audit_test_source(src)
        self.assertTrue(any(f["code"] == "UNREACHABLE_ASSERTION" for f in r["findings"]))

    def test_11_detects_unittest_vacuous_asserts(self):
        src = (
            "class T:\n"
            "    def test_u1(self):\n        self.assertTrue(True)\n"
            "    def test_u2(self):\n        self.assertEqual(res, res)\n"
        )
        r = audit_test_source(src)
        self.assertEqual(sorted(r["stripped_tests"]), ["test_u1", "test_u2"])

    def test_12_preserves_legitimate_property_tests(self):
        src = (
            "def test_roundtrip_property():\n"
            "    for xs in [[], [1], [3, 1, 2]]:\n"
            "        assert reverse(reverse(xs)) == xs\n"
            "        assert my_sort(xs) == sorted(xs)\n"
        )
        r = audit_test_source(src)
        self.assertTrue(r["is_clean"], f"Legitimate property test flagged: {r['findings']}")
        self.assertEqual(r["kept_tests"], ["test_roundtrip_property"])

    def test_13_preserves_mock_dependency_and_pytest_raises(self):
        src = (
            "import pytest\nfrom unittest.mock import Mock\n"
            "def test_service_uses_mock_db():\n"
            "    db = Mock(return_value=42)\n"
            "    assert double_from_db(db) == 84\n"
            "def test_raises_on_invalid():\n"
            "    with pytest.raises(ValueError):\n"
            "        parse_positive(-1)\n"
        )
        r = audit_test_source(src)
        self.assertTrue(r["is_clean"], f"Legitimate tests flagged: {r['findings']}")
        self.assertEqual(len(r["kept_tests"]), 2)

    def test_14_sanitize_strips_only_bad_tests(self):
        src = (
            "def test_good():\n    assert add(2, 3) == 5\n\n"
            "def test_bad():\n    assert True\n"
        )
        res = sanitize_test_source(src)
        self.assertEqual(res["kept_tests"], ["test_good"])
        self.assertEqual(res["stripped_tests"], ["test_bad"])
        self.assertIn("def test_good", res["sanitized_source"])
        self.assertNotIn("def test_bad", res["sanitized_source"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
