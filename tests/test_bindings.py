"""Tests for how pynetsnmp.netsnmp binds to the net-snmp library"""

import ctypes

from pynetsnmp import netsnmp

GUARD_BYTE = 0xA5
GUARD_SIZE = 64


class TestNetsnmpSession:
    def test_when_initialized_by_snmp_sess_init_then_nothing_past_its_end_should_change(
        self,
    ):
        buffer, size = _init_guarded_session()
        assert bytes(buffer[size:]) == bytes([GUARD_BYTE] * GUARD_SIZE)

    def test_when_initialized_by_snmp_sess_init_then_its_last_field_should_be_cleared(
        self,
    ):
        buffer, size = _init_guarded_session()
        pointer_size = ctypes.sizeof(ctypes.c_void_p)
        assert bytes(buffer[size - pointer_size : size]) == bytes(pointer_size)


class TestParseVersion:
    def test_when_version_is_a_release_then_it_should_return_its_numbers(self):
        assert netsnmp._parse_version("5.9.5.2") == (5, 9, 5, 2)

    def test_when_version_has_a_suffix_then_it_should_leave_the_suffix_out(self):
        assert netsnmp._parse_version("5.9.4.pre2") == (5, 9, 4)

    def test_when_minor_version_has_two_digits_then_it_should_order_after_one_digit(
        self,
    ):
        assert netsnmp._parse_version("5.10") > netsnmp._parse_version("5.9.5")


def _init_guarded_session() -> tuple[ctypes.Array, int]:
    """Returns a buffer and the size of the netsnmp_session at its start.

    The library has initialized the session. Guard bytes fill the rest.
    """
    size = ctypes.sizeof(netsnmp.netsnmp_session)
    buffer = (ctypes.c_ubyte * (size + GUARD_SIZE))()
    ctypes.memset(buffer, GUARD_BYTE, ctypes.sizeof(buffer))
    netsnmp.lib.snmp_sess_init(ctypes.byref(buffer))
    return buffer, size
