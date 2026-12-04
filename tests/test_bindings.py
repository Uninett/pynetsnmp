"""Tests for how pynetsnmp.netsnmp binds to the net-snmp library"""

from pynetsnmp import netsnmp


class TestParseVersion:
    def test_when_version_is_a_release_then_it_should_return_its_numbers(self):
        assert netsnmp._parse_version("5.9.5.2") == (5, 9, 5, 2)

    def test_when_version_has_a_suffix_then_it_should_leave_the_suffix_out(self):
        assert netsnmp._parse_version("5.9.4.pre2") == (5, 9, 4)

    def test_when_minor_version_has_two_digits_then_it_should_order_after_one_digit(
        self,
    ):
        assert netsnmp._parse_version("5.10") > netsnmp._parse_version("5.9.5")
