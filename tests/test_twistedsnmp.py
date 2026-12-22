"""Tests for the asynchronous operations of pynetsnmp.twistedsnmp.AgentProxy"""

import logging
from contextlib import suppress

import pytest
import pytest_twisted
from engine_ids import text_engine_id
from twisted.internet import defer, error, reactor, task
from twisted.logger import globalLogPublisher

from pynetsnmp import netsnmp
from pynetsnmp.twistedsnmp import AgentProxy, Snmpv3Error, UnknownEngineIDError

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
STALE_ENGINE_ID = text_engine_id(b"stale")
# Before 5.9.5, net-snmp looks up the user of an incoming report by the agent's
# real engine ID. So it drops a report about a stale one, unless the process
# knows the real ID from discovery or from a session that was given it. 5.9.5
# uses the session's own user instead. It reports its version as 5.9.4, though.
# Its new usm_get_user2() is a better sign of it.
HAS_SESSION_USERS = hasattr(netsnmp.lib, "usm_get_user2")
OPERATIONS = {
    "get": lambda proxy: proxy.get([SYSNAME]),
    "walk": lambda proxy: proxy.walk(SYSNAME),
    "getTable": lambda proxy: proxy.getTable([IFDESCR]),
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


class TestAgentProxyWithGivenEngineId:
    @pytest.mark.parametrize("security_level", ["authNoPriv", "authPriv"])
    @pytest_twisted.ensureDeferred
    async def test_when_engine_id_is_right_then_get_should_succeed_without_discovery(
        self, fresh_snmpd, open_proxy, security_level
    ):
        before = await _read_usm_stats(fresh_snmpd, open_proxy)
        args = fresh_snmpd.v3_args(security_level) + ("-e", fresh_snmpd.engine_id)
        proxy = open_proxy(fresh_snmpd, "v3", cmdLineArgs=args)
        assert await proxy.get([SYSNAME]) == {SYSNAME: fresh_snmpd.sysname}
        after = await _read_usm_stats(fresh_snmpd, open_proxy)
        # One round trip to learn the agent's boots and time, none to discover its
        # engine ID
        assert {oid: after[oid] - before[oid] for oid in after} == {
            USM_STATS_NOT_IN_TIME_WINDOWS: 1,
            USM_STATS_UNKNOWN_ENGINE_IDS: 0,
        }

    @pytest.mark.parametrize("operation", OPERATIONS)
    @pytest.mark.parametrize("security_level", ["authNoPriv", "authPriv"])
    @pytest_twisted.ensureDeferred
    async def test_when_engine_id_is_stale_and_the_real_one_is_known_then_it_should_raise_unknown_engine_id_error(  # noqa: E501
        self, fresh_snmpd, open_proxy, security_level, operation
    ):
        await _discover_engine_id(fresh_snmpd, open_proxy, security_level)
        args = fresh_snmpd.v3_args(security_level) + ("-e", STALE_ENGINE_ID)
        proxy = open_proxy(fresh_snmpd, "v3", cmdLineArgs=args)
        with pytest.raises(UnknownEngineIDError):
            await OPERATIONS[operation](proxy)

    @pytest.mark.skipif(
        not HAS_SESSION_USERS, reason="net-snmp before 5.9.5 drops the report"
    )
    @pytest.mark.parametrize("operation", OPERATIONS)
    @pytest.mark.parametrize("security_level", ["authNoPriv", "authPriv"])
    @pytest_twisted.ensureDeferred
    async def test_when_engine_id_is_stale_and_the_real_one_is_unknown_then_it_should_raise_unknown_engine_id_error(  # noqa: E501
        self, fresh_snmpd, open_proxy, security_level, operation
    ):
        args = fresh_snmpd.v3_args(security_level) + ("-e", STALE_ENGINE_ID)
        proxy = open_proxy(fresh_snmpd, "v3", cmdLineArgs=args)
        with pytest.raises(UnknownEngineIDError):
            await OPERATIONS[operation](proxy)

    @pytest.mark.skipif(
        HAS_SESSION_USERS, reason="net-snmp 5.9.5 and newer pass the report on"
    )
    @pytest.mark.parametrize("security_level", ["authNoPriv", "authPriv"])
    @pytest_twisted.ensureDeferred
    async def test_when_engine_id_is_stale_and_the_real_one_is_unknown_to_old_net_snmp_then_it_should_time_out(  # noqa: E501
        self, fresh_snmpd, open_proxy, security_level
    ):
        args = fresh_snmpd.v3_args(security_level) + ("-e", STALE_ENGINE_ID)
        proxy = open_proxy(fresh_snmpd, "v3", cmdLineArgs=args, timeout=1, tries=0)
        with pytest.raises(error.TimeoutError):
            await proxy.get([SYSNAME])

    @pytest.mark.parametrize("security_level", ["authNoPriv", "authPriv"])
    @pytest_twisted.ensureDeferred
    async def test_when_engine_id_is_stale_then_it_should_log_no_errors(
        self, fresh_snmpd, open_proxy, security_level, logged_errors
    ):
        # Known, so that net-snmp passes the report on whatever its version
        await _discover_engine_id(fresh_snmpd, open_proxy, security_level)
        args = fresh_snmpd.v3_args(security_level) + ("-e", STALE_ENGINE_ID)
        proxy = open_proxy(fresh_snmpd, "v3", cmdLineArgs=args)
        with suppress(UnknownEngineIDError):
            await proxy.get([SYSNAME])
        # Let the reactor run what else the report has scheduled
        await task.deferLater(reactor, 0.1, lambda: None)
        assert logged_errors() == []


class TestAgentProxyOutsideTheTimeWindow:
    @pytest.mark.parametrize("operation", OPERATIONS)
    @pytest.mark.parametrize("security_level", ["authNoPriv", "authPriv"])
    @pytest_twisted.ensureDeferred
    async def test_when_retries_run_out_then_it_should_raise_snmpv3_error(
        self, out_of_time_window_agent, open_proxy, security_level, operation
    ):
        agent = out_of_time_window_agent()
        args = agent.v3_args(security_level) + ("-e", agent.engine_id)
        proxy = open_proxy(agent, "v3", cmdLineArgs=args, timeout=1, tries=1)
        result = OPERATIONS[operation](proxy)
        # A result that never comes then fails the test instead of hanging it
        result.addTimeout(5, reactor)
        with pytest.raises(Snmpv3Error, match="time window"):
            await result

    @pytest_twisted.ensureDeferred
    async def test_given_a_request_failed_by_another_requests_report_when_it_times_out_then_it_should_log_no_errors(  # noqa: E501
        self, out_of_time_window_agent, open_proxy, logged_errors
    ):
        """A report that does not tell which request it is about fails every
        waiting request. One of them may still time out later, which must not
        fire its Deferred a second time.
        """
        # Packets 1, 3 and 4 are the first request and its two retries. The
        # second request gets no answers, and times out after a retry.
        agent = out_of_time_window_agent(answered_packets={1, 3, 4})
        # At authPriv, the agent cannot tell which request it reports about, so
        # giving up on the first request fails the second one too
        args = agent.v3_args("authPriv") + ("-e", agent.engine_id)
        proxy = open_proxy(agent, "v3", cmdLineArgs=args, timeout=1, tries=1)
        first = proxy.get([SYSNAME])
        second = proxy.get([SYSLOCATION])
        # Results that never come then fail the test instead of hanging it
        for result in (first, second):
            result.addTimeout(5, reactor)
        results = await defer.DeferredList([first, second], consumeErrors=True)
        second_succeeded, second_result = results[1]
        assert not second_succeeded
        assert second_result.check(Snmpv3Error)
        assert "time window" in second_result.getErrorMessage()
        await _wait_until(lambda: not _is_waiting(proxy, second))
        # Let the reactor run what the timeout has scheduled
        await task.deferLater(reactor, 0.1, lambda: None)
        assert logged_errors() == []


class TestAgentProxySecurityEngineId:
    @pytest_twisted.ensureDeferred
    async def test_when_engine_id_was_discovered_then_it_should_return_all_of_it(
        self, snmpd, open_proxy
    ):
        proxy = open_proxy(snmpd, "v3")
        await proxy.get([SYSNAME])
        assert proxy.security_engine_id == bytes.fromhex(snmpd.engine_id)

    def test_when_proxy_is_not_open_then_it_should_return_none(self):
        assert AgentProxy("127.0.0.1").security_engine_id is None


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


@pytest.fixture
def logged_errors(caplog):
    """Returns a function that returns the errors logged so far in the test.

    These include errors logged through Twisted's logger, such as errors raised
    by calls the reactor runs. Those do not reach Python's logging. An error
    the reactor logs after an earlier test has ended counts against this one.
    """
    failures = []

    def _observe(event):
        if "log_failure" in event:
            failures.append(event["log_failure"])

    globalLogPublisher.addObserver(_observe)

    def _errors():
        records = [r for r in caplog.records if r.levelno >= logging.ERROR]
        return [r.getMessage() for r in records] + [repr(f.value) for f in failures]

    yield _errors
    globalLogPublisher.removeObserver(_observe)


async def _wait_until(condition, timeout=10):
    """Waits for the reactor to make condition() true"""
    deadline = reactor.seconds() + timeout
    while not condition():
        assert reactor.seconds() < deadline, "timed out waiting"
        await task.deferLater(reactor, 0.1, lambda: None)


def _is_waiting(proxy, deferred):
    return any(d is deferred for d, _oids in proxy.defers.values())


async def _read_usm_stats(agent, open_proxy):
    """Reads an agent's usmStats counters over SNMPv2c, which leaves them alone"""
    proxy = open_proxy(agent)
    return await proxy.get(
        [USM_STATS_NOT_IN_TIME_WINDOWS, USM_STATS_UNKNOWN_ENGINE_IDS]
    )


async def _discover_engine_id(agent, open_proxy, security_level):
    """Lets net-snmp discover the agent's real engine ID, through a request
    without -e
    """
    proxy = open_proxy(agent, "v3", cmdLineArgs=agent.v3_args(security_level))
    await proxy.get([SYSNAME])
