"""pytest plugin: list the risky operations each test performed, or block them.

    pytest --eyalsec-guard
    pytest --eyalsec-guard --eyalsec-guard-block=command,code
    pytest --eyalsec-guard-deps              # what each dependency did
    pytest --eyalsec-guard-deps-json=deps.json
"""

from __future__ import annotations

import json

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
    g.addoption("--eyalsec-guard-deps", action="store_true", default=False,
                help="report what each installed dependency did during the run: commands, hosts, "
                "native libraries, evaluated code, unpickled classes, files")
    g.addoption("--eyalsec-guard-deps-json", default=None, metavar="FILE",
                help="write the dependency report as JSON to FILE; implies --eyalsec-guard-deps")


def _cats(s):
    return {c.strip() for c in (s or "").split(",") if c.strip()}


class _Plugin:
    def __init__(self, config):
        rep = config.getoption("--eyalsec-guard-report")
        self.deps_json = config.getoption("--eyalsec-guard-deps-json")
        self.deps = bool(config.getoption("--eyalsec-guard-deps") or self.deps_json)
        self.block = _cats(config.getoption("--eyalsec-guard-block"))
        self.guard = Guard(
            report=_cats(rep) if rep else None,
            block=self.block,
            allow_commands=config.getoption("--eyalsec-guard-allow-command"),
            sink=lambda ev: None,
            dependencies=self.deps,
            project=str(config.rootpath) if self.deps else None,
        )
        self.block = set(self.guard.block)
        self.by_test = {}
        if self.deps:
            # dependencies act at import time too, so record the whole session;
            # blocking stays limited to the body of each test
            self.guard.block = set()
            install(self.guard)

    def pytest_unconfigure(self, config):
        if self.deps:
            uninstall()

    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_call(self, item):
        start = self.guard.total
        self.guard.block = self.block
        install(self.guard)
        try:
            yield
        finally:
            if self.deps:
                self.guard.block = set()
            else:
                uninstall()
            n = self.guard.total - start
            evs = self.guard.events[-n:] if n > 0 else []
            if evs:
                self.by_test[item.nodeid] = list(evs)
                item.add_report_section(
                    "call", "eyalsec-guard",
                    "\n".join(f"{e.category:15} {e.detail}  [{e.site}]" + ("  BLOCKED" if e.blocked else "") for e in evs),
                )

    def pytest_terminal_summary(self, terminalreporter):
        tr = terminalreporter
        tr.section("eyalsec-guard")
        if self.deps:
            for line in self.guard.format_dependency_report().splitlines():
                tr.write_line(line)
            if self.deps_json:
                uninstall()
                with open(self.deps_json, "w", encoding="utf-8") as fh:
                    json.dump(self.guard.dependency_report(), fh, indent=2)
                    fh.write("\n")
                tr.write_line(f"dependency report written to {self.deps_json}")
        if not self.by_test:
            if not self.deps:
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
    if config.pluginmanager.has_plugin("eyalsec-guard-plugin"):
        return  # already active
    if (config.getoption("--eyalsec-guard") or config.getoption("--eyalsec-guard-block")
            or config.getoption("--eyalsec-guard-deps") or config.getoption("--eyalsec-guard-deps-json")):
        config.pluginmanager.register(_Plugin(config), "eyalsec-guard-plugin")
