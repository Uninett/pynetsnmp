# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

This changelog only lists changes that have been made since this forked version
of pynetsnmp came under the care of Uninett, and later Sikt.

## Unreleased

### Removed

- Dropped explicit support for Python < 3.11.

## [0.3.0] - 2026-12-18

### Added

- `Session.security_engine_id` and `AgentProxy.security_engine_id` return the SNMPv3 security engine ID a session uses, whether given with `-e` or discovered. Reading the `netsnmp_session` field directly cuts the ID off at its first NUL byte ([#15](https://github.com/Uninett/pynetsnmp/issues/15))
- `netsnmp.SnmpError` has new `errno` and `snmp_errno` attributes. When `Session.open()` or `AgentProxy.open()` cannot open a session, they hold net-snmp's error code and the system error number it recorded. The message, which used to be just `snmp_open`, now gives both, e.g. `snmp_open: Unknown host (127.0.0.1:161) (Too many open files)` ([#32](https://github.com/Uninett/pynetsnmp/issues/32))

### Changed

- `ArgumentParseError` is now a subclass of `netsnmp.SnmpError`, so that callers who guard `open()` against `netsnmp.SnmpError` also handle invalid arguments ([#25](https://github.com/Uninett/pynetsnmp/issues/25))

### Fixed

- `AgentProxy` now raises the new `UnknownEngineIDError`, a subclass of `Snmpv3Error`, when an SNMPv3 agent reports that it does not recognise the request's security engine ID. Previously, at the authNoPriv security level, such a report came back as a successful result, so that `getTable()` returned an empty table. This needs net-snmp 5.9.5 or newer. Older versions drop the report, so the request times out instead. They only pass the report on if the process already knows the agent's engine ID ([#16](https://github.com/Uninett/pynetsnmp/issues/16))
- `AgentProxy` no longer mistakes an ordinary response for an SNMPv3 error report when a walk lands on one of the `usmStats` counters ([#16](https://github.com/Uninett/pynetsnmp/issues/16))
- `AgentProxy` requests now fail with `Snmpv3Error` when net-snmp gives up retrying after an agent's notInTimeWindow reports. Previously, such a request never completed ([#17](https://github.com/Uninett/pynetsnmp/issues/17))
- `AgentProxy` no longer logs an `AlreadyCalledError` when a request it has failed because of an SNMPv3 report later gets a response or times out ([#17](https://github.com/Uninett/pynetsnmp/issues/17))
- SNMPv3 reports, such as those about a wrong password or an unknown engine ID, no longer cause an `Unknown operation: 7` error in the log ([#17](https://github.com/Uninett/pynetsnmp/issues/17))
- With net-snmp 5.9.5 and newer, opening a session no longer writes past the end of the memory pynetsnmp allocated for it. The `netsnmp_session` struct lacked the field these versions added ([#26](https://github.com/Uninett/pynetsnmp/issues/26))
- pynetsnmp no longer mistakes the coming net-snmp 5.10 for 5.1, which left several fields out of the `netsnmp_session` struct ([#26](https://github.com/Uninett/pynetsnmp/issues/26))
- `Session.open()` and `AgentProxy.open()` now raise `ArgumentParseError` when net-snmp rejects the command line arguments, instead of a `TypeError`. Its message leaves out the arguments, since they may hold passwords ([#25](https://github.com/Uninett/pynetsnmp/issues/25))

## [0.2.0] - 2026-05-12

### Changed

- Packaging modernized from `setup.py`/`setup.cfg` to `pyproject.toml` ([#9](https://github.com/Uninett/pynetsnmp/issues/9))

### Removed

- Dropped dependencies that were only there because of Python 2 compatibility in older versions:
  - `six` ([#13](https://github.com/Uninett/pynetsnmp/issues/13))
  - `ipaddr` ([#9](https://github.com/Uninett/pynetsnmp/issues/9))
- Dropped explicit support for Python < 3.9.

## [0.1.10] - 2023-11-16

### Fixed

- SNMPv3 error handling routines were not Python 3 compatible. ([#3](https://github.com/Uninett/pynetsnmp/issues/3))
- Broken `TableRetriever` behavior in certain SNMPv3 error situations. ([#4](https://github.com/Uninett/pynetsnmp/issues/4))

## [0.1.9] - 2022-03-18

### Fixed

- A regression that caused IPv6 support to stop working on NET-SNMP 5.9 (and possibly 5.8). ([#2](https://github.com/Uninett/pynetsnmp/issues/2))

## [0.1.8] - 2022-02-08

### Fixed

- A memory leak issue under NET-SNMP 5.8 and newer.

## [0.1.7] - 2021-07-28

### Fixed

- An incorrect link back to this repo in the package metadata.

## [0.1.6] - 2021-07-28

### Fixed

- Enable compatibility with NET-SNMP 5.8
