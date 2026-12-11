import unittest

from corporate_check import (
    is_corporate_password,
    is_corporate_domain
)


class TestCorporateCheck(unittest.TestCase):

    def test_corporate_password(self):
        self.assertTrue(
            is_corporate_password("CorporateTest123!")
        )

    def test_non_corporate_password(self):
        self.assertFalse(
            is_corporate_password("DummyPass123")
        )

    def test_corporate_domain(self):
        self.assertTrue(
            is_corporate_domain("corp.test")
        )

    def test_external_domain(self):
        self.assertFalse(
            is_corporate_domain("malurl-test-server")
        )

    def test_fake_corporate_domain(self):
        self.assertFalse(
            is_corporate_domain("corp.test.fake.com")
        )

    def test_case_insensitive_domain(self):
        self.assertTrue(
            is_corporate_domain("CORP.TEST")
        )


if __name__ == "__main__":
    unittest.main()