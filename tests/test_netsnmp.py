"""Tests for the synchronous operations of pynetsnmp.netsnmp.Session"""

import pytest

from pynetsnmp import netsnmp

SYSOBJECTID = (1, 3, 6, 1, 2, 1, 1, 2, 0)
SYSNAME = (1, 3, 6, 1, 2, 1, 1, 5, 0)
SYSLOCATION = (1, 3, 6, 1, 2, 1, 1, 6, 0)
MISSING = (1, 3, 6, 1, 2, 1, 1, 5, 1)
SNMPENGINEID = (1, 3, 6, 1, 6, 3, 10, 2, 1, 1, 0)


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
