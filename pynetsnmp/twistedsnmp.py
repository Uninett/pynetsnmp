import logging
import struct

from ipaddress import ip_address

from twisted.internet import reactor
from twisted.internet.error import TimeoutError
from twisted.python import failure
from twisted.internet import defer

from . import netsnmp
from .CONSTANTS import *


class Timer(object):
    callLater = None


timer = Timer()
fdMap = {}

PDU_ERRORS = {
    SNMP_ERR_NOERROR: "We have no problems here",
    SNMP_ERR_TOOBIG: "Packet too big",
    SNMP_ERR_NOSUCHNAME: "Unknown oid",
    SNMP_ERR_BADVALUE: "Bad value",
    SNMP_ERR_READONLY: "Oid is read-only",
    SNMP_ERR_GENERR: "General error",
    SNMP_ERR_NOACCESS: "Permission denied",
    SNMP_ERR_WRONGTYPE: "Wrong type",
    SNMP_ERR_WRONGLENGTH: "Bad length",
    SNMP_ERR_WRONGENCODING: "Bad encoding",
    SNMP_ERR_WRONGVALUE: "Bad value",
    SNMP_ERR_NOCREATION: "No creation",
    SNMP_ERR_INCONSISTENTVALUE: "Inconsistent value",
    SNMP_ERR_RESOURCEUNAVAILABLE: "Resource unavailable",
    SNMP_ERR_COMMITFAILED: "Commit failed",
    SNMP_ERR_UNDOFAILED: "Undo failed",
    SNMP_ERR_AUTHORIZATIONERROR: "Authorization error",
    SNMP_ERR_NOTWRITABLE: "Not writable",
    SNMP_ERR_INCONSISTENTNAME: "Inconsistent name",
}


def checkTimeouts():
    """Handle timeouts for Net-SNMP"""
    timer.callLater = None
    netsnmp.lib.snmp_timeout()
    updateReactor()


class SnmpReader:  # (IReadDescriptor):
    """Respond to input events"""

    def logPrefix(self):
        return 'SnmpReader'

    def __init__(self, fd):
        self.fd = fd

    def doRead(self):
        netsnmp.snmp_read(self.fd)
        # updateReactor()

    def fileno(self):
        return self.fd

    def connectionLost(self, why):
        del fdMap[self.fd]


def updateReactor():
    """Add/remove event handlers for SNMP file descriptors and timers"""

    fds, t = netsnmp.snmp_select_info()
    log = netsnmp._getLogger("updateReactor")
    if log.getEffectiveLevel() < logging.DEBUG:
        log.debug('reactor settings: %r, %r', fds, t)
    for fd in fds:
        if fd not in fdMap:
            reader = SnmpReader(fd)
            fdMap[fd] = reader
            reactor.addReader(reader)
    current = set(fdMap.keys())
    need = set(fds)
    doomed = current - need
    for d in doomed:
        reactor.removeReader(fdMap[d])
        del fdMap[d]
    if timer.callLater:
        timer.callLater.cancel()
        timer.callLater = None
    if t is not None:
        timer.callLater = reactor.callLater(t, checkTimeouts)


class SnmpNameError(Exception):
    def __init__(self, oid):
        Exception.__init__(self, 'Bad Name', oid)


def asOidStr(oid):
    """converts an oid int sequence to an oid string"""
    return '.' + '.'.join([str(x) for x in oid])


def asOid(oidStr):
    """converts an OID string into a tuple of integers"""
    return tuple([int(x) for x in oidStr.strip('.').split('.')])


def _get_agent_spec(ipobj, interface, port):
    """take an IP address object and port number and produce a net-snmp
    agent specification (see the snmpcmd manpage)"""
    if ipobj.version == 4:
        agent = "udp:%s:%s" % (ipobj.compressed, port)
    elif ipobj.version == 6:
        if ipobj.is_link_local:
            if interface is None:
                raise RuntimeError(
                    "Cannot create agent specification "
                    "from link local IPv6 address without an interface"
                )
            else:
                agent = "udp6:[%s%%%s]:%s" % (ipobj.compressed, interface, port)
        else:
            agent = "udp6:[%s]:%s" % (ipobj.compressed, port)
    else:
        raise RuntimeError(
            "Cannot create agent specification for IP address version: %s"
            % ipobj.version
        )
    return agent


class SnmpError(Exception):
    def __init__(self, message, *args, **kwargs):
        self.message = message

    def __str__(self):
        return self.message

    def __repr__(self):
        return self.message


class Snmpv3Error(SnmpError):
    pass


class UnknownEngineIDError(Snmpv3Error):
    """The agent did not recognise the security engine ID of a request.

    This typically means that a known engine ID, passed with -e, is stale,
    e.g. because the device was replaced or its engine ID was reconfigured.
    """


USM_STATS_NOT_IN_TIME_WINDOWS = ".1.3.6.1.6.3.15.1.1.2.0"
USM_STATS_UNKNOWN_ENGINE_IDS = ".1.3.6.1.6.3.15.1.1.4.0"

USM_STATS_OIDS = {
    # usmStatsWrongDigests
    ".1.3.6.1.6.3.15.1.1.5.0": "check zSnmpAuthType and zSnmpAuthPassword, packet did not include the expected digest value",  # noqa: E501
    # usmStatsUnknownUserNames
    ".1.3.6.1.6.3.15.1.1.3.0": "check zSnmpSecurityName, packet referenced an unknown user",  # noqa: E501
    # usmStatsUnsupportedSecLevels
    ".1.3.6.1.6.3.15.1.1.1.0": "packet requested an unknown or unavailable security level",  # noqa: E501
    # usmStatsDecryptionErrors
    ".1.3.6.1.6.3.15.1.1.6.0": "check zSnmpPrivType, packet could not be decrypted",
    USM_STATS_UNKNOWN_ENGINE_IDS: "packet referenced an unknown security engine ID",
    USM_STATS_NOT_IN_TIME_WINDOWS: "packet was not in the agent's time window, check the agent's engine boots and time",  # noqa: E501
}

# Reports that deserve a more specific error than Snmpv3Error
USM_STATS_ERRORS = {
    USM_STATS_UNKNOWN_ENGINE_IDS: UnknownEngineIDError,
}


def _usm_stats_error(usm_stats_oid):
    """Returns the error a REPORT PDU indicates with a usmStats counter.

    usm_stats_oid is the OID string of the report's first varbind, usually a
    usmStats counter, or None for a report without varbinds.
    """
    if usm_stats_oid is None:
        return Snmpv3Error("packet dropped")
    default_message = "packet dropped (OID: {0})".format(usm_stats_oid)
    message = USM_STATS_OIDS.get(usm_stats_oid, default_message)
    return USM_STATS_ERRORS.get(usm_stats_oid, Snmpv3Error)(message)


def _fire_unless_called(deferred, result):
    """Fires a request's deferred with a result or a Failure, unless it has
    already fired.

    A report does not always tell which request it is about. Every waiting
    request then fails, but all except one may still get a response or time
    out later.
    """
    if deferred.called:
        return
    if isinstance(result, failure.Failure):
        deferred.errback(result)
    else:
        deferred.callback(result)


class AgentProxy(object):
    """The public methods on AgentProxy (get, walk, getbulk) expect input OIDs
    to be strings, and the result they produce is a dictionary.  The
    dictionary keys are OID strings and the values are the values returned by
    the SNMP requests.

    The private methods (_get, _walk, _getbulk) expect input OIDs to be tuples
    of integers.  These methods generate a result that is a list of pairs,
    each pair consisting of the OID string and the value that is returned by
    the SNMP query. The list is ordered correctly by the OID (i.e. it is not
    ordered by the OID string)."""

    def __init__(
        self,
        ip,
        port=161,
        community='public',
        snmpVersion='1',
        protocol=None,
        allowCache=False,
        timeout=1.5,
        tries=3,
        cmdLineArgs=(),
    ):
        self.ip = ip
        self.port = port
        self.community = community
        self.snmpVersion = snmpVersion
        self.timeout = timeout
        self.tries = tries
        self.cmdLineArgs = cmdLineArgs
        self.defers = {}
        self.session = None
        self._log = netsnmp._getLogger("agentproxy")

    def _signSafePop(self, d, intkey):
        """
        Attempt to pop the item at intkey from dictionary d. Upon failure, try to
        convert intkey from a signed to an unsigned integer and try to pop again.

        This addresses potential integer rollover issues caused by the fact that
        netsnmp_pdu.reqid is a c_long and the netsnmp_callback function pointer
        definition specifies it as a c_int.
        See ZEN-4481.
        """
        try:
            return d.pop(intkey)
        except KeyError as ex:
            if intkey < 0:
                self._log.debug("Negative ID for _signSafePop: %s", intkey)
                # convert to unsigned, try that key
                uintkey = struct.unpack("I", struct.pack("i", intkey))[0]
                try:
                    return d.pop(uintkey)
                except KeyError:
                    # nothing by the unsigned key either,
                    # throw the original KeyError for consistency
                    raise ex
            raise

    def callback(self, pdu):
        """netsnmp session callback"""
        result = []
        response = netsnmp.getResult(pdu, self._log)

        try:
            d, oids_requested = self._signSafePop(self.defers, pdu.reqid)
        except KeyError:
            # We seem to end up here if we use bad credentials with authPriv.
            # The only reasonable thing to do is call all of the deferreds with
            # Snmpv3Errors.
            for usmStatsOid, count in response:
                usmStatsOidStr = asOidStr(usmStatsOid)

                if usmStatsOidStr == USM_STATS_NOT_IN_TIME_WINDOWS:
                    # Some devices use usmStatsNotInTimeWindows as a normal part of the
                    # SNMPv3 handshake (JIRA-1565)
                    # net-snmp automatically retries the request with the previous
                    # request_id and the values for
                    # msgAuthoritativeEngineBoots and msgAuthoritativeEngineTime from
                    # this error packet
                    self._log.debug(
                        "Received a usmStatsNotInTimeWindows error. Some devices use "
                        "usmStatsNotInTimeWindows as a normal part of the SNMPv3 "
                        "handshake."
                    )
                    return

                if usmStatsOidStr == ".1.3.6.1.2.1.1.1.0":
                    # Some devices (Cisco Nexus/MDS) use sysDescr as a normal part of
                    # the SNMPv3 handshake (JIRA-7943)
                    self._log.debug(
                        "Received sysDescr during handshake. Some devices use sysDescr "
                        "as a normal part of the SNMPv3 handshake."
                    )
                    return

                break
            else:
                usmStatsOidStr = None

            for d in (d for d, rOids in self.defers.values() if not d.called):
                error = failure.Failure(_usm_stats_error(usmStatsOidStr))
                reactor.callLater(0, _fire_unless_called, d, error)

            return

        for oid, value in response:
            if isinstance(value, tuple):
                value = asOidStr(value)
            result.append((oid, value))
        # An agent sends usmStats counters as error indications only in REPORT
        # PDUs. A walk may also land on one, in an ordinary RESPONSE.
        if (
            pdu.command == SNMP_MSG_REPORT
            and len(result) == 1
            and result[0][0] not in oids_requested
        ):
            usmStatsOidStr = asOidStr(result[0][0])
            if usmStatsOidStr == USM_STATS_NOT_IN_TIME_WINDOWS:
                # net-snmp retries the request. When it runs out of retries, it
                # calls sec_error() after this, to end the request.
                self.defers[pdu.reqid] = (d, oids_requested)
                return
            elif usmStatsOidStr in USM_STATS_OIDS:
                error = failure.Failure(_usm_stats_error(usmStatsOidStr))
                reactor.callLater(0, _fire_unless_called, d, error)
                return
        if pdu.errstat != netsnmp.SNMP_ERR_NOERROR:
            pduError = PDU_ERRORS.get(pdu.errstat, 'Unknown error (%d)' % pdu.errstat)
            message = "Packet for %s has error: %s" % (self.ip, pduError)
            if pdu.errstat in (
                SNMP_ERR_NOACCESS,
                SNMP_ERR_RESOURCEUNAVAILABLE,
                SNMP_ERR_AUTHORIZATIONERROR,
            ):
                error = failure.Failure(SnmpError(message))
                reactor.callLater(0, _fire_unless_called, d, error)
                return
            else:
                result = []
                self._log.warning(message + '. OIDS: %s', oids_requested)

        reactor.callLater(0, _fire_unless_called, d, result)

    def timeout_(self, reqid):
        d = self._signSafePop(self.defers, reqid)[0]
        error = failure.Failure(TimeoutError())
        reactor.callLater(0, _fire_unless_called, d, error)

    def sec_error(self, reqid, pdu):
        """netsnmp session callback for an SNMPv3 security error that ended a
        request.

        pdu is usually the report that ended it. callback() has then already
        been called with that report, and has failed the request. The exception
        is a notInTimeWindow report: net-snmp retries the request, so callback()
        keeps it waiting. When net-snmp runs out of retries, it drops the
        request, and no response or timeout follows. The request must then fail
        here.
        """
        deferreds = self._pop_requests_ended_by(reqid)
        if not deferreds:
            return
        response = netsnmp.getResult(pdu, self._log)
        usm_stats_oid = asOidStr(response[0][0]) if response else None
        for d in deferreds:
            error = failure.Failure(_usm_stats_error(usm_stats_oid))
            # Like callback(), leave firing to the reactor. Firing from within
            # net-snmp's callback can crash the process, e.g. when a callback
            # closes the session.
            reactor.callLater(0, _fire_unless_called, d, error)

    def _pop_requests_ended_by(self, reqid):
        """Returns the deferreds of the requests a security error may have
        ended. A request found by its ID is removed from the waiting ones.
        """
        if reqid == 0:
            # An agent reports with request ID 0 when it cannot decrypt the
            # request, so there is no telling which request ended. Like
            # callback(), fail every waiting request. They stay waiting, since
            # all except one may still get a response or time out.
            return [d for d, _oids in self.defers.values()]
        try:
            return [self._signSafePop(self.defers, reqid)[0]]
        except KeyError:
            # callback() has already failed it, or snmp_send() has not
            # returned it yet
            return []

    def _getCmdLineArgs(self):
        if not self.cmdLineArgs:
            return ()

        version = str(self.snmpVersion).lstrip('v')
        if version == '2':
            version += 'c'

        if '%' in self.ip:
            address, interface = self.ip.split('%')
        else:
            address = self.ip
            interface = None

        self._log.debug("AgentProxy._getCmdLineArgs: address=%s", address)

        ipobj = ip_address(address)
        agent = _get_agent_spec(ipobj, interface, self.port)

        cmdLineArgs = list(self.cmdLineArgs) + [
            '-v',
            str(version),
            '-c',
            self.community,
            '-t',
            str(self.timeout),
            '-r',
            str(self.tries),
            agent,
        ]
        return cmdLineArgs

    def open(self):
        if self.session is not None:
            self.session.close()
            self.session = None

        peername = _get_agent_spec(ip_address(self.ip), None, self.port)
        self.session = netsnmp.Session(
            version=netsnmp.SNMP_VERSION_MAP.get(
                self.snmpVersion, netsnmp.SNMP_VERSION_2c
            ),
            timeout=int(self.timeout),
            retries=int(self.tries),
            peername=peername,
            community=self.community,
            community_len=len(self.community),
            cmdLineArgs=self._getCmdLineArgs(),
        )

        self.session.callback = self.callback
        self.session.timeout = self.timeout_
        self.session.sec_error = self.sec_error
        self.session.open()
        updateReactor()

    def close(self):
        if self.session is not None:
            self.session.close()
            self.session = None
        updateReactor()

    @property
    def security_engine_id(self):
        """The SNMPv3 security engine ID of this proxy's session, as bytes, or None.

        See netsnmp.Session.security_engine_id.
        """
        if self.session is None:
            return None
        return self.session.security_engine_id

    def _get(self, oids, timeout=None, retryCount=None):
        d = defer.Deferred()
        try:
            self.defers[self.session.get(oids)] = (d, oids)
        except Exception as ex:
            return defer.fail(ex)
        updateReactor()
        return d

    def _set(self, oids, timeout=None, retryCount=None):
        d = defer.Deferred()
        try:
            self.defers[self.session.set(oids)] = (d, oids)
        except Exception as ex:
            return defer.fail(ex)
        updateReactor()
        return d

    def _walk(self, oid, timeout=None, retryCount=None):
        d = defer.Deferred()
        try:
            self.defers[self.session.walk(oid)] = (d, (oid,))
        except netsnmp.SnmpTimeoutError:
            return defer.fail(TimeoutError())
        except Exception as ex:
            return defer.fail(ex)
        updateReactor()
        return d

    def _getbulk(self, nonrepeaters, maxrepititions, oids):
        d = defer.Deferred()
        try:
            self.defers[self.session.getbulk(nonrepeaters, maxrepititions, oids)] = (
                d,
                oids,
            )
        except Exception as ex:
            return defer.fail(ex)
        updateReactor()
        return d

    def getTable(self, oids, **kw):
        from pynetsnmp.tableretriever import TableRetriever

        try:
            t = TableRetriever(self, oids, **kw)
        except Exception as ex:
            return defer.fail(ex)
        updateReactor()
        return t()

    def get(self, oidStrs, timeout=None, retryCount=None):
        oids = [asOid(oidStr) for oidStr in oidStrs]
        deferred = self._get(oids, timeout, retryCount)
        deferred.addCallback(self._convertToDict)
        return deferred

    def set(self, oidStrs, timeout=None, retryCount=None):
        oids = [(asOid(oidStr), _type, value) for oidStr, _type, value in oidStrs]
        deferred = self._set(oids, timeout, retryCount)
        deferred.addCallback(self._convertToDict)
        return deferred

    def walk(self, oidStr, timeout=None, retryCount=None):
        deferred = self._walk(asOid(oidStr), timeout, retryCount)
        deferred.addCallback(self._convertToDict)
        return deferred

    def getbulk(self, nonrepeaters, maxrepititions, oidStrs):
        oids = [asOid(oidStr) for oidStr in oidStrs]
        deferred = self._getbulk(nonrepeaters, maxrepititions, oids)
        deferred.addCallback(self._convertToDict)
        return deferred

    def _convertToDict(self, result):
        def strKey(item):
            return asOidStr(item[0]), item[1]

        if isinstance(result, list):
            return dict(map(strKey, result))
        return result


class _FakeProtocol:
    protocol = None

    def port(self):
        return self


snmpprotocol = _FakeProtocol()
