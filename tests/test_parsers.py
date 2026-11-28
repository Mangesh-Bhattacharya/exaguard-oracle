import unittest

from exaguard.checks.base import directive, ini_value, kv_attribute, truthy


class TestDirective(unittest.TestCase):
    def test_last_value_wins(self):
        text = "PermitRootLogin yes\nPermitRootLogin no\n"
        self.assertEqual(directive(text, "PermitRootLogin"), "no")

    def test_comments_ignored(self):
        text = "#PermitRootLogin no\n  # PermitRootLogin no\n"
        self.assertEqual(directive(text, "PermitRootLogin", "yes"), "yes")

    def test_case_insensitive_key(self):
        self.assertEqual(directive("permitrootlogin no", "PermitRootLogin"), "no")

    def test_leading_whitespace_ok(self):
        self.assertEqual(directive("\t PermitRootLogin  no  ", "PermitRootLogin"), "no")

    def test_default_when_absent(self):
        self.assertIsNone(directive("Port 22", "PermitRootLogin"))

    def test_no_partial_key_match(self):
        # "PermitRootLoginFoo" must not satisfy a query for "PermitRootLogin"
        self.assertIsNone(directive("PermitRootLoginFoo no", "PermitRootLogin"))


class TestKvAttribute(unittest.TestCase):
    CELL = "\t name:  \t exacel01\n\t httpsAccess: \t ALL\n\t status: online\n"

    def test_tab_padded_cellcli_output(self):
        self.assertEqual(kv_attribute(self.CELL, "name"), "exacel01")
        self.assertEqual(kv_attribute(self.CELL, "httpsAccess"), "ALL")

    def test_missing_attribute(self):
        self.assertIsNone(kv_attribute(self.CELL, "snmpSubscriber"))

    def test_empty_value_is_empty_string(self):
        self.assertEqual(kv_attribute("\t smtpToAddr: \t\n", "smtpToAddr"), "")


class TestIniValue(unittest.TestCase):
    def test_tab_separated(self):
        self.assertEqual(ini_value("PASS_MAX_DAYS\t99999\n", "PASS_MAX_DAYS"), "99999")

    def test_equals_separated_with_quotes(self):
        self.assertEqual(ini_value("SQLNET.ENCRYPTION_SERVER = 'REQUIRED'",
                                   "SQLNET.ENCRYPTION_SERVER"), "REQUIRED")

    def test_comment_skipped(self):
        self.assertIsNone(ini_value("# PASS_MAX_DAYS 90", "PASS_MAX_DAYS"))

    def test_dotted_key_not_treated_as_regex(self):
        # "SQLNET.ENCRYPTION_SERVER" must not match "SQLNETxENCRYPTION_SERVER"
        self.assertIsNone(ini_value("SQLNETxENCRYPTION_SERVER=REQUIRED",
                                    "SQLNET.ENCRYPTION_SERVER"))


class TestTruthy(unittest.TestCase):
    def test_variants(self):
        for v in ("TRUE", "yes", "On", "1", "enabled"):
            self.assertTrue(truthy(v), v)
        for v in ("false", "no", "off", "0", "", None):
            self.assertFalse(truthy(v), v)


if __name__ == "__main__":
    unittest.main()
