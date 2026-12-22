# pynetsnmp-2

This is a Python ctypes wrapper for the [NET-SNMP](http://www.net-snmp.org/)
library. It is a fork of Zenoss'
[pynetsnmp](https://github.com/zenoss/pynetsnmp) library. The main improvement
over `pynetsnmp` is **Python 3 support**.

## Running the tests

The test suite needs:

- the NET-SNMP library, which pynetsnmp itself needs too;
- [uv](https://docs.astral.sh/uv/), whose `uvx` runs the
  [snmpsim](https://github.com/lextudio/snmpsim) agent simulator;
- optionally NET-SNMP's own agent, `snmpd`, for the tests of protocol
  details. On Debian and Ubuntu, it is in the `snmpd` package. Without it,
  those tests are skipped, unless the `CI` environment variable is set. Then
  they fail, so that a CI run cannot pass without running them.

Run the tests with:

```sh
uv run --group test pytest
```

## Development

This repository uses [ruff](https://docs.astral.sh/ruff/) as a Python source code
formatter and linter.

A pre-commit hook will format new code automatically before committing.
To enable this pre-commit hook, run

```console
$ pre-commit install
```