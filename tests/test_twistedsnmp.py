"""Tests for the asynchronous operations of pynetsnmp.twistedsnmp.AgentProxy"""

import pytest
import pytest_twisted
from twisted.internet import error

from pynetsnmp.twistedsnmp import AgentProxy

SYSOBJECTID = ".1.3.6.1.2.1.1.2.0"
SYSNAME = ".1.3.6.1.2.1.1.5.0"
SYSLOCATION = ".1.3.6.1.2.1.1.6.0"
IFDESCR = ".1.3.6.1.2.1.2.2.1.2"
USM_STATS_NOT_IN_TIME_WINDOWS = ".1.3.6.1.6.3.15.1.1.2.0"
USM_STATS_UNKNOWN_USER_NAMES = ".1.3.6.1.6.3.15.1.1.3.0"
USM_STATS_UNKNOWN_ENGINE_IDS = ".1.3.6.1.6.3.15.1.1.4.0"
IFDESCR_TABLE = {
    IFDESCR: {
        f"{IFDESCR}.1": b"lo",
        f"{IFDESCR}.2": b"eth0",
        f"{IFDESCR}.3": b"eth1",
    }
}


class TestAgentProxyGet:
    @pytest.mark.parametrize("version", ["v1", "v2c", "v3"])
    @pytest_twisted.ensureDeferred
    async def test_when_credentials_are_right_then_it_should_return_the_value(
        self, snmpsim, open_proxy, version
    ):
        proxy = open_proxy(snmpsim, version)
        assert await proxy.get([SYSNAME]) == {SYSNAME: snmpsim.sysname}

    @pytest_twisted.ensureDeferred
    async def test_when_using_ipv6_then_it_should_return_the_value(
        self, snmpsim, open_proxy
    ):
        snmpsim.require_ipv6()
        proxy = open_proxy(snmpsim, host=snmpsim.ipv6_address)
        assert await proxy.get([SYSNAME]) == {SYSNAME: snmpsim.sysname}

    @pytest_twisted.ensureDeferred
    async def test_when_value_is_an_oid_then_it_should_return_an_oid_string(
        self, snmpsim, open_proxy
    ):
        proxy = open_proxy(snmpsim)
        assert await proxy.get([SYSOBJECTID]) == {SYSOBJECTID: ".1.3.6.1.4.1.99999.1"}

    @pytest_twisted.ensureDeferred
    async def test_when_agent_does_not_answer_then_it_should_time_out(
        self, snmpsim, open_proxy
    ):
        # snmpsim silently ignores unknown communities. AgentProxy passes tries
        # to net-snmp as its retry count, so tries=0 means a single attempt.
        proxy = open_proxy(snmpsim, community="unknown", timeout=1, tries=0)
        with pytest.raises(error.TimeoutError):
            await proxy.get([SYSNAME])


class TestAgentProxyWalk:
    @pytest_twisted.ensureDeferred
    async def test_when_walking_from_a_scalar_then_it_should_return_only_the_next_value(
        self, snmpsim, open_proxy
    ):
        proxy = open_proxy(snmpsim)
        assert await proxy.walk(SYSNAME) == {SYSLOCATION: b"Somewhere in /dev/null"}

    @pytest.mark.parametrize(
        "start, counter",
        [
            pytest.param(
                USM_STATS_NOT_IN_TIME_WINDOWS,
                USM_STATS_UNKNOWN_USER_NAMES,
                id="unknownUserNames",
            ),
            pytest.param(
                USM_STATS_UNKNOWN_USER_NAMES,
                USM_STATS_UNKNOWN_ENGINE_IDS,
                id="unknownEngineIDs",
            ),
        ],
    )
    @pytest_twisted.ensureDeferred
    async def test_when_next_oid_is_a_usm_stats_counter_then_it_should_return_it(
        self, snmpd, open_proxy, start, counter
    ):
        proxy = open_proxy(snmpd)
        result = await proxy.walk(start)
        assert list(result) == [counter]


class TestAgentProxyGetTable:
    @pytest.mark.parametrize("version", ["v1", "v2c", "v3"])
    @pytest_twisted.ensureDeferred
    async def test_when_credentials_are_right_then_it_should_return_the_whole_column(
        self, snmpsim, open_proxy, version
    ):
        proxy = open_proxy(snmpsim, version)
        assert await proxy.getTable([IFDESCR]) == IFDESCR_TABLE


@pytest.fixture
def open_proxy():
    """Returns a function that opens agent proxies to a test agent, and closes
    them afterwards
    """
    proxies = []

    def _open(agent, version="v2c", host=None, **kwargs):
        if version == "v3":
            kwargs.setdefault("cmdLineArgs", agent.v3_args())
        kwargs.setdefault("community", agent.community)
        proxy = AgentProxy(
            host or agent.ipv4_address, agent.port, snmpVersion=version, **kwargs
        )
        proxy.open()
        proxies.append(proxy)
        return proxy

    yield _open
    for proxy in proxies:
        proxy.close()
