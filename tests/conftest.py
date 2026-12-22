"""Fixtures that run local SNMP agents for the tests to query"""

from __future__ import annotations

import errno
import itertools
import os
import signal
import socket
import subprocess
import threading
import time
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from shutil import which
from typing import NoReturn

import out_of_time_window
import pytest
from engine_ids import text_engine_id

FIXTURE_DIR = Path(__file__).parent / "snmp_fixtures"
IPV4_LOOPBACK = "127.0.0.1"
IPV6_LOOPBACK = "::1"
COMMUNITY = "public"
V3_USER = "testuser"
V3_AUTH_PROTOCOL = "SHA"
V3_AUTH_PASSWORD = "authpass123"
V3_PRIV_PROTOCOL = "AES"
V3_PRIV_PASSWORD = "privpass123"


SNMPSIM_ENGINE_ID = text_engine_id(b"pynetsnmp")
SNMPD_ENGINE_ID = text_engine_id(b"snmpd")
OUT_OF_TIME_WINDOW_ENGINE_ID = text_engine_id(b"outoftimewindow")
RECORDED_SYSNAME = "simagent.example.org"  # in snmp_fixtures/public.snmprec
SNMPD_SYSNAME = "testagent"
# snmpsim runs in its own Python 3.11 environment, since it is very slow on
# Python 3.13+ (https://github.com/lextudio/pysnmp/issues/223). It needs pysmi
# and cryptography, but does not declare them as dependencies. It does not pin
# pysnmp either, and SNMPv3 privacy fails with pysnmp 7.1.34.
SNMPSIM = "snmpsim==1.2.0"
SNMPSIM_EXTRAS = ("pysnmp==7.1.27", "pysmi==2.0.0", "cryptography==46.0.7")
AGENT_STARTUP_TIMEOUT = 60  # seconds; uvx may have to download snmpsim first
# An SNMPv2c GET of sysName.0 with community "public", BER-encoded by hand, so
# that checking whether an agent is up does not depend on the library under test
SYSNAME_GET_REQUEST = bytes.fromhex(
    "302602010104067075626c6963a019020101020100020100300e300c06082b060102010105000500"
)


@dataclass(frozen=True)
class SnmpAgent:
    """Describes how to reach a local test agent"""

    port: int
    engine_id: str
    ipv6: bool
    sysname: bytes
    community: str = COMMUNITY
    v3_context: str = ""
    ipv4_address: str = IPV4_LOOPBACK
    ipv6_address: str = IPV6_LOOPBACK

    @property
    def ipv4_peer(self) -> str:
        return f"{self.ipv4_address}:{self.port}"

    @property
    def ipv6_peer(self) -> str:
        return f"udp6:[{self.ipv6_address}]:{self.port}"

    def require_ipv6(self):
        """Skips the calling test if this agent does not listen on IPv6 loopback"""
        if not self.ipv6:
            pytest.skip("IPv6 loopback is not available")

    def community_args(self, version: str = "v2c") -> tuple[str, ...]:
        """Returns net-snmp command line options for an SNMPv1 or v2c session"""
        return (f"-{version}", "-c", self.community)

    def v3_args(self, security_level: str = "authPriv") -> tuple[str, ...]:
        """Returns net-snmp command line options for an SNMPv3 session with
        security level authPriv or authNoPriv.

        authNoPriv only works against the snmpd fixture: the snmpsim user requires
        privacy.
        """
        args = ("-v3", "-l", security_level, "-u", V3_USER)
        args += ("-a", V3_AUTH_PROTOCOL, "-A", V3_AUTH_PASSWORD)
        if security_level == "authPriv":
            args += ("-x", V3_PRIV_PROTOCOL, "-X", V3_PRIV_PASSWORD)
        if self.v3_context:
            args += ("-n", self.v3_context)
        return args


@pytest.fixture(scope="session")
def snmpsim(tmp_path_factory):
    """Runs snmpsim on loopback, serving the recordings in snmp_fixtures.

    snmpsim picks the recording by community, or for SNMPv3 by context name. The
    returned agent's v3_args() therefore select the context that matches the
    community.
    """
    if not which("uvx"):
        _skip_or_fail_in_ci("uvx is needed to run snmpsim")
    ipv6 = _has_ipv6_loopback()
    port = _find_free_udp_port(ipv6)
    cache_dir = tmp_path_factory.mktemp("snmpsim-cache")
    command = _build_snmpsim_command(port, ipv6, cache_dir)
    with _running_agent(command, port):
        yield SnmpAgent(
            port=port,
            engine_id=SNMPSIM_ENGINE_ID,
            ipv6=ipv6,
            sysname=RECORDED_SYSNAME.encode(),
            v3_context=COMMUNITY,
        )


@pytest.fixture(scope="session")
def snmpd(tmp_path_factory):
    """Runs net-snmp's own agent on loopback, for tests that need its exact
    protocol behaviour, such as its SNMPv3 reports.

    Apart from sysName, it serves data about the host it runs on.
    """
    with _running_snmpd(tmp_path_factory, SNMPD_ENGINE_ID) as agent:
        yield agent


@pytest.fixture
def fresh_snmpd(tmp_path_factory):
    """Like snmpd, but runs an agent for this test only, with an engine ID that no
    other test uses.

    net-snmp caches what it learns about an engine, such as its boots and time, for
    the whole process. A fresh engine ID lets a test control what the process
    knows about the engine.
    """
    engine_id = text_engine_id(f"fresh{next(_fresh_engine_numbers)}".encode())
    with _running_snmpd(tmp_path_factory, engine_id) as agent:
        yield agent


_fresh_engine_numbers = itertools.count()


@pytest.fixture
def out_of_time_window_agent():
    """Returns a function that starts a fake agent, which answers SNMPv3 requests
    with notInTimeWindow reports, so that net-snmp gives up on them after its
    retries. The agents stop after the test.

    The function takes the numbers of the packets to answer, counting from 1,
    or None to answer them all. The agent cannot answer engine ID discovery, so
    requests must pass its engine ID with -e. See out_of_time_window for
    details.
    """
    with ExitStack() as stack:

        def _start(answered_packets=None):
            agent = _running_out_of_time_window_agent(answered_packets)
            return stack.enter_context(agent)

        yield _start


@contextmanager
def _running_out_of_time_window_agent(answered_packets):
    stop = threading.Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((IPV4_LOOPBACK, 0))
        thread = threading.Thread(
            target=out_of_time_window.serve, args=(sock, stop, answered_packets)
        )
        thread.start()
        try:
            yield SnmpAgent(
                port=sock.getsockname()[1],
                engine_id=OUT_OF_TIME_WINDOW_ENGINE_ID,
                ipv6=False,
                sysname=b"",
            )
        finally:
            stop.set()
            thread.join()


@contextmanager
def _running_snmpd(tmp_path_factory: pytest.TempPathFactory, engine_id: str):
    """Runs snmpd for as long as the context lasts, yielding its SnmpAgent"""
    # Debian leaves /usr/sbin out of ordinary users' PATH
    binary = which("snmpd", path=f"{os.environ.get('PATH', '')}:/usr/sbin")
    if not binary:
        _skip_or_fail_in_ci("snmpd is needed for this test")
    ipv6 = _has_ipv6_loopback()
    port = _find_free_udp_port(ipv6)
    workdir = tmp_path_factory.mktemp("snmpd")
    config = _write_snmpd_config(workdir, port, ipv6, engine_id)
    # Logging to stderr lets pytest show why snmpd failed to start
    command = [binary, "-f", "-C", "-c", str(config), "-Le"]
    # A private persistent directory keeps snmpd away from the host's net-snmp
    # state. It must not hold the config, since snmpd saves a snmpd.conf there.
    persistent_dir = workdir / "persistent"
    persistent_dir.mkdir()
    env = {**os.environ, "SNMP_PERSISTENT_DIR": str(persistent_dir)}
    with _running_agent(command, port, env):
        yield SnmpAgent(
            port=port,
            engine_id=engine_id,
            ipv6=ipv6,
            sysname=SNMPD_SYSNAME.encode(),
        )


def _skip_or_fail_in_ci(reason: str) -> NoReturn:
    """Skips the test, except on CI, where a skipped harness would pass silently"""
    if os.environ.get("CI"):
        pytest.fail(reason)
    pytest.skip(reason)


def _has_ipv6_loopback() -> bool:
    try:
        # Creating the socket fails if the kernel has no IPv6 at all
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
            sock.bind((IPV6_LOOPBACK, 0))
    except OSError:
        return False
    return True


def _find_free_udp_port(ipv6: bool) -> int:
    """Returns a UDP port that is free on IPv4 loopback, and on IPv6 loopback if
    requested
    """
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind((IPV4_LOOPBACK, 0))
            port = sock.getsockname()[1]
        if not ipv6 or _is_free_on_ipv6_loopback(port):
            return port


def _is_free_on_ipv6_loopback(port: int) -> bool:
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((IPV6_LOOPBACK, port))
        except OSError as error:
            if error.errno != errno.EADDRINUSE:
                raise
            return False
    return True


def _write_snmpd_config(workdir: Path, port: int, ipv6: bool, engine_id: str) -> Path:
    addresses = [f"udp:{IPV4_LOOPBACK}:{port}"]
    if ipv6:
        addresses.append(f"udp6:[{IPV6_LOOPBACK}]:{port}")
    config = workdir / "agent.conf"
    config.write_text(
        f"""\
agentaddress {",".join(addresses)}
rocommunity {COMMUNITY} {IPV4_LOOPBACK}
rocommunity6 {COMMUNITY} {IPV6_LOOPBACK}
createUser {V3_USER} {V3_AUTH_PROTOCOL} {V3_AUTH_PASSWORD} {V3_PRIV_PROTOCOL} {V3_PRIV_PASSWORD}
rouser {V3_USER} auth
exactEngineID 0x{engine_id}
sysname {SNMPD_SYSNAME}
"""  # noqa: E501
    )
    return config


def _build_snmpsim_command(port: int, ipv6: bool, cache_dir: Path) -> list[str]:
    command = ["uvx", "--python=3.11"]
    command += [f"--with={requirement}" for requirement in SNMPSIM_EXTRAS]
    command += [f"--from={SNMPSIM}", "snmpsim-command-responder"]
    # A private index cache: snmpsim trusts any index newer than its recording,
    # even one left truncated by a simulator killed while writing it
    command += ["--log-level=error", f"--cache-dir={cache_dir}"]
    # Everything after --v3-engine-id configures that engine, so it must come first
    command += [
        f"--v3-engine-id={SNMPSIM_ENGINE_ID}",
        f"--data-dir={FIXTURE_DIR}",
        f"--agent-udpv4-endpoint={IPV4_LOOPBACK}:{port}",
        f"--v3-user={V3_USER}",
        f"--v3-auth-proto={V3_AUTH_PROTOCOL}",
        f"--v3-auth-key={V3_AUTH_PASSWORD}",
        f"--v3-priv-proto={V3_PRIV_PROTOCOL}",
        f"--v3-priv-key={V3_PRIV_PASSWORD}",
    ]
    if ipv6:
        command.append(f"--agent-udpv6-endpoint=[{IPV6_LOOPBACK}]:{port}")
    return command


@contextmanager
def _running_agent(command: list[str], port: int, env: dict | None = None):
    """Runs an agent process for as long as the context lasts"""
    # A new session puts the process, and any children it starts (as uvx does),
    # in one process group that teardown can kill
    proc = subprocess.Popen(command, env=env, start_new_session=True)
    try:
        _wait_for_agent(proc, port)
        yield
    finally:
        _kill_process_group(proc)


def _wait_for_agent(proc: subprocess.Popen, port: int):
    """Waits until the agent process answers SNMP queries on port"""
    deadline = time.monotonic() + AGENT_STARTUP_TIMEOUT
    while not _agent_answers(port):
        if proc.poll() is not None:
            pytest.fail(
                f"Agent process exited prematurely (exit code {proc.returncode})"
            )
        if time.monotonic() > deadline:
            pytest.fail(f"Agent did not answer within {AGENT_STARTUP_TIMEOUT} seconds")
        time.sleep(0.5)


def _agent_answers(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        # Connecting makes recv() fail at once on an ICMP port unreachable,
        # instead of waiting out the timeout
        sock.connect((IPV4_LOOPBACK, port))
        try:
            sock.send(SYSNAME_GET_REQUEST)
            sock.recv(1500)
        except OSError:
            return False
    return True


def _kill_process_group(proc: subprocess.Popen):
    """Kills the process group led by proc, then reaps proc.

    proc must lead its own process group, e.g. by having been started with
    start_new_session=True. Processes that are already gone are ignored.
    """
    # A session leader's pid is also its process group id. Unlike
    # os.getpgid(proc.pid), using it directly still works after proc is reaped.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()
