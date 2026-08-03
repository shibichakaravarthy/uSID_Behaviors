"""Unit tests for the NEXT-CSID checks in srv6observe.checks."""

import unittest

from srv6observe import checks


def _pr(ingress_da, egress_da):
    """Minimal probe result carrying only the evolution fields the
    C-SID checks read."""
    return {"evolution": {"outer_dst": [ingress_da, egress_da]}}


class TestNextCsidShift(unittest.TestCase):
    def test_correct_shift_passes(self):
        ok, msg = checks.next_csid_shift(
            _pr("fcbb:3000:1:2::", "fcbb:3000:2::"), True)
        self.assertTrue(ok, msg)

    def test_unshifted_da_fails(self):
        ok, _ = checks.next_csid_shift(
            _pr("fcbb:3000:1:2::", "fcbb:3000:1:2::"), True)
        self.assertFalse(ok)

    def test_wrong_shift_fails(self):
        ok, _ = checks.next_csid_shift(
            _pr("fcbb:3000:1:2::", "fcbb:3000:3::"), True)
        self.assertFalse(ok)

    def test_shift_consumes_last_csid_to_block(self):
        ok, msg = checks.next_csid_shift(
            _pr("fcbb:3000:2::", "fcbb:3000::"), True)
        self.assertTrue(ok, msg)

    def test_inconsistent_da_fails(self):
        pr = {"evolution": {"outer_dst": [
            {"inconsistent": ["a", "b"]}, "fcbb:3000:2::"]}}
        ok, _ = checks.next_csid_shift(pr, True)
        self.assertFalse(ok)

    def test_no_pair_fails(self):
        ok, _ = checks.next_csid_shift(_pr("fcbb:3000:1:2::", None), True)
        self.assertFalse(ok)

    def test_bad_param_fails(self):
        ok, _ = checks.next_csid_shift(
            _pr("fcbb:3000:1:2::", "fcbb:3000:2::"), "yes")
        self.assertFalse(ok)

    def test_custom_format_mapping(self):
        # lblen 48/nflen 16: block fcbb:3000:aaaa kept, tail shifted.
        ok, msg = checks.next_csid_shift(
            _pr("fcbb:3000:aaaa:1:2::", "fcbb:3000:aaaa:2::"),
            {"lblen": 48, "nflen": 16})
        self.assertTrue(ok, msg)


class TestArgumentZeroFallback(unittest.TestCase):
    def test_fallback_passes(self):
        # Argument zero at ingress; egress DA came from the SRH,
        # not from a shift.
        ok, msg = checks.argument_zero_fallback(
            _pr("fcbb:3000:1::", "fcbb:3000:2::"), True)
        self.assertTrue(ok, msg)

    def test_decap_egress_passes(self):
        ok, msg = checks.argument_zero_fallback(
            _pr("fcbb:3000:5::", "2001:db8:102::2"), True)
        self.assertTrue(ok, msg)

    def test_nonzero_argument_fails(self):
        ok, _ = checks.argument_zero_fallback(
            _pr("fcbb:3000:1:2::", "fcbb:3000:2::"), True)
        self.assertFalse(ok)

    def test_shifted_egress_fails(self):
        # A shift of fcbb:3000:1:: yields fcbb:3000:: — observing it
        # means the fallback branch was NOT taken.
        ok, _ = checks.argument_zero_fallback(
            _pr("fcbb:3000:1::", "fcbb:3000::"), True)
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
