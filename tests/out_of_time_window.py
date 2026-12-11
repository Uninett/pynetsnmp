"""A fake SNMPv3 agent that answers every request with a notInTimeWindow report.

net-snmp retries a request that gets such a report. The fake agent answers the
retries the same way, so net-snmp gives up once it has used its retries. The
reports are unauthenticated, which net-snmp accepts for a report, so the agent
needs no keys.

The messages are BER-encoded by hand, so that the agent does not depend on the
library under test.
"""

from __future__ import annotations

import itertools
import socket
import threading
from collections.abc import Container
from typing import NamedTuple

# usmStatsNotInTimeWindows.0 (1.3.6.1.6.3.15.1.1.2.0), BER-encoded
NOT_IN_TIME_WINDOWS = bytes.fromhex("2b060106030f01010200")
SEQUENCE = 0x30
INTEGER = 0x02
OCTET_STRING = 0x04
OBJECT_IDENTIFIER = 0x06
COUNTER32 = 0x41
REPORT_PDU = 0xA8


class Element(NamedTuple):
    tag: int
    value: bytes


def serve(
    sock: socket.socket,
    stop: threading.Event,
    answered_packets: Container[int] | None = None,
) -> None:
    """Answers requests on a bound UDP socket until stop is set.

    answered_packets are the numbers of the packets to answer, counting from 1.
    None answers them all.
    """
    sock.settimeout(0.1)
    packet_numbers = itertools.count(1)
    while not stop.is_set():
        try:
            request, peer = sock.recvfrom(65535)
        except socket.timeout:
            continue
        number = next(packet_numbers)
        if answered_packets is None or number in answered_packets:
            sock.sendto(_report_for(request), peer)


def _report_for(request: bytes) -> bytes:
    """Returns a notInTimeWindow report for an SNMPv3 request"""
    _version, global_data, security_parameters, scoped_pdu = _elements(
        _content(request)
    )
    msg_id = _elements(global_data.value)[0].value
    engine_id = _elements(_content(security_parameters.value))[0].value
    request_id = _request_id(scoped_pdu)

    varbind = _tlv(
        SEQUENCE,
        _tlv(OBJECT_IDENTIFIER, NOT_IN_TIME_WINDOWS) + _tlv(COUNTER32, b"\x01"),
    )
    pdu = _tlv(
        REPORT_PDU,
        _tlv(INTEGER, request_id) + _integer(0) + _integer(0) + _tlv(SEQUENCE, varbind),
    )
    usm_parameters = _tlv(
        SEQUENCE,
        _tlv(OCTET_STRING, engine_id)
        + _integer(1)  # msgAuthoritativeEngineBoots
        + _integer(100)  # msgAuthoritativeEngineTime
        + _tlv(OCTET_STRING, b"")  # msgUserName
        + _tlv(OCTET_STRING, b"")  # msgAuthenticationParameters
        + _tlv(OCTET_STRING, b""),  # msgPrivacyParameters
    )
    header = _tlv(
        SEQUENCE,
        _tlv(INTEGER, msg_id)
        + _integer(65507)  # msgMaxSize
        + _tlv(OCTET_STRING, b"\x00")  # msgFlags: noAuthNoPriv, not reportable
        + _integer(3),  # msgSecurityModel: USM
    )
    scoped = _tlv(
        SEQUENCE, _tlv(OCTET_STRING, engine_id) + _tlv(OCTET_STRING, b"") + pdu
    )
    return _tlv(
        SEQUENCE, _integer(3) + header + _tlv(OCTET_STRING, usm_parameters) + scoped
    )


def _request_id(scoped_pdu: Element) -> bytes:
    """Returns the encoded request ID of a scoped PDU.

    Like a real agent, it gives 0 for an encrypted PDU, whose request ID it
    cannot read.
    """
    if scoped_pdu.tag != SEQUENCE:
        return b"\x00"
    _context_engine_id, _context_name, pdu = _elements(scoped_pdu.value)
    return _elements(pdu.value)[0].value


def _elements(content: bytes) -> list[Element]:
    """Returns the BER elements that make up the content of a constructed one"""
    elements = []
    position = 0
    while position < len(content):
        tag, value, position = _read_tlv(content, position)
        elements.append(Element(tag, value))
    return elements


def _content(tlv: bytes) -> bytes:
    """Returns the content of a single BER element"""
    return _read_tlv(tlv, 0)[1]


def _read_tlv(data: bytes, position: int) -> tuple[int, bytes, int]:
    """Returns the tag and content of the BER element at position, and where the
    next element starts
    """
    tag = data[position]
    length = data[position + 1]
    position += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    return tag, data[position : position + length], position + length


def _tlv(tag: int, value: bytes) -> bytes:
    length = len(value)
    if length < 0x80:
        encoded_length = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        encoded_length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + encoded_length + value


def _integer(value: int) -> bytes:
    return _tlv(
        INTEGER, value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True)
    )
