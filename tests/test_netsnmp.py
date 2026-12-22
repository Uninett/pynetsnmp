"""Tests for the synchronous operations of pynetsnmp.netsnmp.Session"""

import ctypes
import errno
import os
import re
import resource
from contextlib import contextmanager
from unittest.mock import Mock

import pytest
from engine_ids import text_engine_id

from pynetsnmp import netsnmp

SYSOBJECTID = (1, 3, 6, 1, 2, 1, 1, 2, 0)
SYSNAME = (1, 3, 6, 1, 2, 1, 1, 5, 0)
SYSLOCATION = (1, 3, 6, 1, 2, 1, 1, 6, 0)
MISSING = (1, 3, 6, 1, 2, 1, 1, 5, 1)
SNMPENGINEID = (1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0)
AUTH_PASSWORD = "authsecret"
PRIV_PASSWORD = "privsecret"
V2C_ARGS = ("-v2c", "-c", "public", "127.0.0.1:161")
# Not an IPv4 address, nor a host name
INVALID_PEER = "udp:300.1.1.1:161"
INVALID_PEER_ARGS = ("-v2c", "-c", "public", INVALID_PEER)
FILE_DESCRIPTOR_LIMIT = 256


class TestSessionOpen:
    @pytest.mark.parametrize("engine_id", ["zz", "8000"])
    def test_when_engine_id_is_invalid_then_it_should_raise_argument_parse_error(
        self, engine_id
    ):
        session = netsnmp.Session(cmdLineArgs=_v3_args_with_engine_id(engine_id))
        with pytest.raises(netsnmp.ArgumentParseError):
            session.open()

    def test_when_arguments_are_invalid_then_it_should_raise_an_snmp_error(self):
        session = netsnmp.Session(cmdLineArgs=_v3_args_with_engine_id("zz"))
        with pytest.raises(netsnmp.SnmpError):
            session.open()

    def test_when_arguments_are_invalid_then_it_should_not_call_snmp_perror(
        self, monkeypatch
    ):
        snmp_perror = Mock()
        monkeypatch.setattr(netsnmp.lib, "snmp_perror", snmp_perror)
        session = netsnmp.Session(cmdLineArgs=_v3_args_with_engine_id("zz"))
        with pytest.raises(netsnmp.ArgumentParseError):
            session.open()
        snmp_perror.assert_not_called()

    def test_when_arguments_are_invalid_then_its_error_should_not_reveal_passwords(
        self,
    ):
        session = netsnmp.Session(cmdLineArgs=_v3_args_with_engine_id("zz"))
        with pytest.raises(netsnmp.ArgumentParseError) as error:
            session.open()
        assert AUTH_PASSWORD not in str(error.value)
        assert PRIV_PASSWORD not in str(error.value)

    def test_when_arguments_are_invalid_then_its_error_should_have_no_errno(self):
        session = netsnmp.Session(cmdLineArgs=_v3_args_with_engine_id("zz"))
        with pytest.raises(netsnmp.ArgumentParseError) as error:
            session.open()
        assert error.value.errno is None

    def test_when_no_file_descriptors_are_left_then_its_error_should_have_errno_emfile(
        self,
    ):
        with pytest.raises(netsnmp.SnmpError) as error:
            _open_with_no_free_file_descriptors(V2C_ARGS)
        assert error.value.errno == errno.EMFILE

    def test_when_no_file_descriptors_are_left_then_its_error_should_say_so(self):
        too_many_open_files = re.escape(os.strerror(errno.EMFILE))
        with pytest.raises(netsnmp.SnmpError, match=too_many_open_files):
            _open_with_no_free_file_descriptors(V2C_ARGS)

    def test_when_peer_is_invalid_then_its_error_should_have_snmp_errno_bad_address(
        self,
    ):
        session = netsnmp.Session(cmdLineArgs=INVALID_PEER_ARGS)
        with pytest.raises(netsnmp.SnmpError) as error:
            session.open()
        assert error.value.snmp_errno == netsnmp.SNMPERR_BAD_ADDRESS

    def test_when_peer_is_invalid_then_its_error_should_name_it(self):
        session = netsnmp.Session(cmdLineArgs=INVALID_PEER_ARGS)
        with pytest.raises(netsnmp.SnmpError, match=re.escape(INVALID_PEER)):
            session.open()

    def test_when_a_caller_has_redeclared_snmp_api_errstring_then_its_error_should_still_name_the_peer(  # noqa: E501
        self, monkeypatch
    ):
        # NAV declares that the shared function returns a char pointer
        errstring = netsnmp.lib.snmp_api_errstring
        monkeypatch.setattr(errstring, "restype", ctypes.POINTER(ctypes.c_char))
        session = netsnmp.Session(cmdLineArgs=INVALID_PEER_ARGS)
        with pytest.raises(netsnmp.SnmpError, match=re.escape(INVALID_PEER)):
            session.open()


class TestSessionSget:
    @pytest.mark.parametrize("version", ["v1", "v2c"])
    def test_when_community_is_known_then_it_should_return_the_value(
        self, snmpsim, open_session, version
    ):
        session = open_session(*snmpsim.community_args(version), snmpsim.ipv4_peer)
        assert session.sget([SYSNAME]) == {SYSNAME: snmpsim.sysname}

    def test_when_using_snmpv3_then_it_should_return_the_value(
        self, snmpsim, open_session
    ):
        session = open_session(*snmpsim.v3_args(), snmpsim.ipv4_peer)
        assert session.sget([SYSNAME]) == {SYSNAME: snmpsim.sysname}

    def test_when_using_ipv6_then_it_should_return_the_value(
        self, snmpsim, open_session
    ):
        snmpsim.require_ipv6()
        session = open_session(*snmpsim.community_args(), snmpsim.ipv6_peer)
        assert session.sget([SYSNAME]) == {SYSNAME: snmpsim.sysname}

    def test_when_asking_for_several_oids_then_it_should_return_all_values(
        self, snmpsim, open_session
    ):
        session = open_session(*snmpsim.community_args(), snmpsim.ipv4_peer)
        assert session.sget([SYSNAME, SYSLOCATION]) == {
            SYSNAME: snmpsim.sysname,
            SYSLOCATION: b"Somewhere in /dev/null",
        }

    def test_when_value_is_an_oid_then_it_should_return_a_tuple(
        self, snmpsim, open_session
    ):
        session = open_session(*snmpsim.community_args(), snmpsim.ipv4_peer)
        assert session.sget([SYSOBJECTID]) == {
            SYSOBJECTID: (1, 3, 6, 1, 4, 1, 99999, 1)
        }

    @pytest.mark.parametrize("version", ["v1", "v2c"])
    def test_when_oid_is_missing_then_it_should_return_none_as_its_value(
        self, snmpsim, open_session, version
    ):
        session = open_session(*snmpsim.community_args(version), snmpsim.ipv4_peer)
        assert session.sget([MISSING]) == {MISSING: None}

    def test_when_agent_does_not_answer_then_it_should_return_none(
        self, snmpsim, open_session
    ):
        # snmpsim silently ignores unknown communities. No retries and a short
        # timeout keep the test fast.
        session = open_session(
            "-v2c", "-c", "unknown", "-r", "0", "-t", "1", snmpsim.ipv4_peer
        )
        assert session.sget([SYSNAME]) is None


class TestSessionSgetFromNetSnmpAgent:
    def test_when_using_snmpv3_then_it_should_return_the_value(
        self, snmpd, open_session
    ):
        session = open_session(*snmpd.v3_args(), snmpd.ipv4_peer)
        assert session.sget([SYSNAME]) == {SYSNAME: snmpd.sysname}

    def test_when_asking_for_the_engine_id_then_it_should_return_the_configured_one(
        self, snmpd, open_session
    ):
        session = open_session(*snmpd.v3_args(), snmpd.ipv4_peer)
        assert session.sget([SNMPENGINEID]) == {
            SNMPENGINEID: bytes.fromhex(snmpd.engine_id)
        }


class TestSessionSecurityEngineId:
    def test_when_no_request_has_been_made_then_it_should_return_none(
        self, snmpd, open_session
    ):
        session = open_session(*snmpd.v3_args(), snmpd.ipv4_peer)
        assert session.security_engine_id is None

    def test_when_engine_id_was_discovered_then_it_should_return_all_of_it(
        self, snmpd, open_session
    ):
        session = open_session(*snmpd.v3_args(), snmpd.ipv4_peer)
        session.sget([SYSNAME])
        assert session.security_engine_id == bytes.fromhex(snmpd.engine_id)

    def test_when_engine_id_was_given_then_it_should_return_it_before_any_request(
        self, snmpd, open_session
    ):
        given = text_engine_id(b"given")
        session = open_session(*snmpd.v3_args(), "-e", given, snmpd.ipv4_peer)
        assert session.security_engine_id == bytes.fromhex(given)

    def test_when_session_was_never_opened_then_it_should_return_none(self):
        assert netsnmp.Session().security_engine_id is None

    def test_when_session_was_closed_then_it_should_return_none(self, snmpd):
        # Not via open_session, which would close the session a second time
        session = netsnmp.Session(cmdLineArgs=(*snmpd.v3_args(), snmpd.ipv4_peer))
        session.open()
        session.sget([SYSNAME])
        session.close()
        assert session.security_engine_id is None

    def test_when_using_snmpv2c_then_it_should_return_none(self, snmpsim, open_session):
        session = open_session(*snmpsim.community_args(), snmpsim.ipv4_peer)
        session.sget([SYSNAME])
        assert session.security_engine_id is None


@pytest.fixture
def open_session():
    """Returns a function that opens net-snmp sessions, and closes them afterwards"""
    sessions = []

    def _open(*cmdline_args):
        session = netsnmp.Session(cmdLineArgs=cmdline_args)
        session.open()
        sessions.append(session)
        return session

    yield _open
    for session in sessions:
        session.close()


def _open_with_no_free_file_descriptors(cmdline_args):
    """Opens a session with no file descriptor left for it"""
    # net-snmp initializes itself during the first open in a process. Let it
    # do so with file descriptors to spare.
    _open_and_close(cmdline_args)
    session = netsnmp.Session(cmdLineArgs=cmdline_args)
    try:
        with _no_free_file_descriptors():
            session.open()
    finally:
        session.close()


def _open_and_close(cmdline_args):
    """Opens a session and closes it again"""
    session = netsnmp.Session(cmdLineArgs=cmdline_args)
    session.open()
    session.close()


@contextmanager
def _no_free_file_descriptors():
    """Leaves no file descriptor free within the block"""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    fillers = []
    try:
        # A low limit is quick to fill
        resource.setrlimit(
            resource.RLIMIT_NOFILE, (min(soft, FILE_DESCRIPTOR_LIMIT), hard)
        )
        _fill_file_descriptors(fillers)
        yield
    finally:
        for filler in fillers:
            os.close(filler)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def _fill_file_descriptors(fillers):
    """Opens file descriptors into fillers until none are left"""
    while True:
        try:
            fillers.append(os.open(os.devnull, os.O_RDONLY))
        except OSError as error:
            if error.errno != errno.EMFILE:
                raise
            return


def _v3_args_with_engine_id(engine_id):
    """Returns authPriv command line arguments with the given engine ID"""
    # net-snmp blanks out the passwords as it parses them. The engine ID comes
    # first, so that an invalid one stops the parsing while they are still set.
    return (
        *("-e", engine_id, "-v3", "-l", "authPriv", "-u", "testuser"),
        *("-a", "SHA", "-A", AUTH_PASSWORD, "-x", "AES", "-X", PRIV_PASSWORD),
        "127.0.0.1:161",
    )
