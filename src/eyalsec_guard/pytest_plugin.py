"""pytest plugin: list the risky operations each test performed, or block them.

    pytest --eyalsec-guard
    pytest --eyalsec-guard --eyalsec-guard-block=command,code
"""

from __future__ import annotations

import pytest

from . import Guard, install, uninstall


def pytest_addoption(parser):
    g = parser.getgroup("eyalsec-guard")
    g.addoption("--eyalsec-guard", action="store_true", default=False,
                help="record shell commands, eval/exec, pickle loads and connections per test")
    g.addoption("--eyalsec-guard-report", default=None,
                help="categories to record (comma list or 'all')")
    g.addoption("--eyalsec-guard-block", default="",
                help="categories to block; a blocked operation fails the test")
    g.addoption("--eyalsec-guard-allow-command", action="append", default=[],
                help="command regex never blocked; repeatable")


def _cats(s):
    return {c.strip() for c in (s or "").split(",") if c.strip()}


class _Plugin:
    def __init__(self, config):
        rep = config.getoption("--eyalsec-guard-report")
        self.guard = Guard(
            report=_cats(rep) if rep else None,
            block=_cats(config.getoption("--eyalsec-guard-block")),
            allow_commands=config.getoption("--eyalsec-guard-allow-command"),
            sink=lambda ev: None,
        )
        self.by_test = {}

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item):
        start = len(self.guard.events)
        install(self.guard)
        try:
            yield
        finally:
            uninstall()
            evs = self.guard.events[start:]
            if evs:
                self.by_test[item.nodeid] = list(evs)
                item.add_report_section(
                    "call", "eyalsec-guard",
                    "\n".join(f"{e.category:15} {e.detail}  [{e.site}]" + ("  BLOCKED" if e.blocked else "") for e in evs),
                )

    def pytest_terminal_summary(self, terminalreporter):
        tr = terminalreporter
        tr.section("eyalsec-guard")
        if not self.by_test:
            tr.write_line("no risky operations recorded")
            return
        n = sum(len(v) for v in self.by_test.values())
        tr.write_line(f"{n} risky operation(s) in {len(self.by_test)} test(s):")
        for nodeid, evs in self.by_test.items():
            tr.write_line(f"  {nodeid}")
            for e in evs[:20]:
                tr.write_line(f"    {e.category:15} {e.detail[:120]}" + ("  BLOCKED" if e.blocked else ""))
        tr.write_line("Did untrusted input reach them? es-python shows it: https://eyalsec.com/docs/python-security-testing")


def pytest_configure(config):
    if config.getoption("--eyalsec-guard") or config.getoption("--eyalsec-guard-block"):
        config.pluginmanager.register(_Plugin(config), "eyalsec-guard-plugin")
