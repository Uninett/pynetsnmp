"""Tests for the synchronous operations of pynetsnmp.netsnmp.Session"""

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


def _v3_args_with_engine_id(engine_id):
    """Returns authPriv command line arguments with the given engine ID"""
    # net-snmp blanks out the passwords as it parses them. The engine ID comes
    # first, so that an invalid one stops the parsing while they are still set.
    return (
        *("-e", engine_id, "-v3", "-l", "authPriv", "-u", "testuser"),
        *("-a", "SHA", "-A", AUTH_PASSWORD, "-x", "AES", "-X", PRIV_PASSWORD),
        "127.0.0.1:161",
    )
