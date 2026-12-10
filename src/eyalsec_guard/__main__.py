"""Run a Python program under eyalsec-guard.

    python -m eyalsec_guard [options] script.py [args...]
    python -m eyalsec_guard [options] -m module [args...]
    python -m eyalsec_guard --deps app.py        # what each dependency did
"""

from __future__ import annotations

import argparse
import json
import runpy
import sys

from . import CATEGORIES, Guard, GuardBlocked, __version__, install, uninstall


def _cats(s: str):
    return {c.strip() for c in s.split(",") if c.strip()}


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="eyalsec-guard",
        description="Report or block shell commands, eval/exec, pickle loads, network "
        "connections and other risky operations of a Python program, with the line "
        "of code that did it.",
        epilog="Categories: " + ", ".join(CATEGORIES) + ". Default report: command, code, "
        "deserialization, network. Taint tracking (did untrusted input reach it?): "
        "https://eyalsec.com/docs/python-security-guides",
    )
    p.add_argument("--version", action="version", version=f"eyalsec-guard {__version__}")
    p.add_argument("--report", type=_cats, help="categories to report (comma list or 'all')")
    p.add_argument("--block", type=_cats, default=set(), help="categories to block (comma list or 'all')")
    p.add_argument("--allow-command", action="append", default=[], metavar="REGEX",
                   help="command (program name or path) never blocked; repeatable")
    p.add_argument("--allow-host", action="append", default=None, metavar="GLOB",
                   help="host or IP never blocked (default: localhost, 127.0.0.1, ::1); repeatable")
    p.add_argument("--log", metavar="FILE", help="append JSON lines here instead of stderr")
    p.add_argument("--include-libraries", action="store_true",
                   help="also report eval/exec/marshal called directly from installed packages")
    p.add_argument("--deps", action="store_true",
                   help="at exit, print what each installed dependency did: commands run, hosts "
                   "contacted, native libraries loaded, code evaluated, classes unpickled, files touched")
    p.add_argument("--deps-json", metavar="FILE",
                   help="write the dependency report as JSON to FILE ('-' for stdout); implies --deps")
    p.add_argument("--project", metavar="DIR",
                   help="with --deps: your project directory (default: the current directory); "
                   "files read outside it are listed per dependency")
    p.add_argument("-m", dest="module", help="run a module, like python -m")
    p.add_argument("target", nargs="?", help="script to run")
    p.add_argument("args", nargs=argparse.REMAINDER)
    a = p.parse_args(argv)
    if not a.module and not a.target:
        p.error("give a script or -m module")

    kw = dict(
        report=a.report, block=a.block, allow_commands=a.allow_command,
        log=a.log, include_libraries=a.include_libraries,
    )
    if a.allow_host is not None:
        kw["allow_hosts"] = a.allow_host + ["localhost", "127.0.0.1", "::1"]
    deps = a.deps or bool(a.deps_json)
    if deps:
        kw["dependencies"] = True
        kw["project"] = a.project
        if not a.log:
            kw["sink"] = lambda ev: None  # the report at exit replaces the per-event lines
    guard = install(Guard(**kw))

    try:
        return _run(a)
    finally:
        if deps:
            _write_deps(guard, a.deps_json)


def _write_deps(guard, json_path) -> None:
    uninstall()  # writing the report is not part of the program
    if json_path == "-":
        sys.stdout.write(json.dumps(guard.dependency_report(), indent=2) + "\n")
        return
    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(guard.dependency_report(), fh, indent=2)
            fh.write("\n")
    sys.stderr.write(guard.format_dependency_report() + "\n")


def _run(a) -> int:
    try:
        if a.module:
            rest = ([a.target] if a.target else []) + a.args
            sys.argv = [a.module] + rest
            runpy.run_module(a.module, run_name="__main__", alter_sys=True)
        else:
            sys.argv = [a.target] + a.args
            runpy.run_path(a.target, run_name="__main__")
    except GuardBlocked as e:
        sys.stderr.write(f"[eyalsec-guard] {e} at {e.event.site}\n")
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
