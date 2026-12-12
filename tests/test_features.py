import unittest

from dnsentinel.features import (
    is_ignored,
    longest_label,
    registered_domain,
    shannon_entropy,
    subdomain,
)


class TestFeatures(unittest.TestCase):
    def test_entropy_empty(self):
        self.assertEqual(shannon_entropy(""), 0.0)

    def test_entropy_repeated_is_zero(self):
        self.assertEqual(shannon_entropy("aaaaaa"), 0.0)

    def test_random_has_more_entropy_than_word(self):
        normal = shannon_entropy("google")
        random_like = shannon_entropy("x7bq9k2m4z8vw1")
        self.assertGreater(random_like, normal)

    def test_registered_domain(self):
        self.assertEqual(registered_domain("a.b.tunnel.com"), "tunnel.com")
        self.assertEqual(registered_domain("google.com"), "google.com")

    def test_subdomain(self):
        self.assertEqual(subdomain("datos.secretos.tunnel.com"), "datos.secretos")
        self.assertEqual(subdomain("google.com"), "")

    def test_longest_label(self):
        self.assertEqual(longest_label("ab.cdef.gh"), 4)

    def test_ignored(self):
        self.assertTrue(is_ignored("1.0.168.192.in-addr.arpa"))
        self.assertFalse(is_ignored("www.google.com"))


if __name__ == "__main__":
    unittest.main()
