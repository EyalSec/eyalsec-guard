"""pytest-eyalsec-guard, tested through pytester in a fresh pytest process."""

import json

try:
    from importlib import metadata
except ImportError:  # pragma: no cover
    import importlib_metadata as metadata

import pytest_eyalsec_guard


def test_both_distributions_are_installed_and_versions_match():
    assert metadata.version("pytest-eyalsec-guard") == pytest_eyalsec_guard.__version__
    assert metadata.version("eyalsec-guard")


def test_plugin_is_registered_once(pytester):
    # eyalsec-guard and pytest-eyalsec-guard are both installed; a second
    # registration would make pytest refuse to start ("option names already added")
    r = pytester.runpytest_subprocess("--help")
    assert r.ret == 0
    out = r.stdout.str()
    assert out.count("--eyalsec-guard-block") == 1
    assert out.count("--eyalsec-guard-deps-json") == 1
    r = pytester.runpytest_subprocess("--trace-config", "--collect-only")
    assert r.ret in (0, 5)
    registered = [l for l in r.stdout.lines if "eyalsec_guard.pytest_plugin" in l or "eyalsec-guard-" in l]
    assert len([l for l in r.stdout.lines if l.strip().startswith("eyalsec-guard-")]) == 1, registered


def test_only_eyalsec_guard_declares_the_plugin_entry_point():
    owners = set()
    for dist in metadata.distributions():
        for ep in dist.entry_points:
            if ep.group == "pytest11" and ep.value.startswith("eyalsec_guard"):
                owners.add(dist.metadata["Name"])
    assert owners == {"eyalsec-guard"}


def test_off_by_default(pytester):
    pytester.makepyfile("import os\ndef test_a():\n    assert os.system('true') == 0\n")
    r = pytester.runpytest_subprocess()
    r.assert_outcomes(passed=1)
    assert "eyalsec-guard" not in r.stdout.str().split("rootdir")[-1].split("\n", 2)[-1]


def test_reports_what_each_test_did(pytester):
    pytester.makepyfile(
        "import os\n"
        "def test_shells_out():\n    os.system('true')\n"
        "def test_quiet():\n    pass\n"
    )
    r = pytester.runpytest_subprocess("--eyalsec-guard")
    r.assert_outcomes(passed=2)
    r.stdout.fnmatch_lines(["*1 risky operation(s) in 1 test(s):", "*test_shells_out", "*command*true*"])


def test_block_command_fails_the_test(pytester):
    pytester.makepyfile(
        "import subprocess\n"
        "def test_shells_out():\n    subprocess.run(['echo', 'should-not-run'])\n"
        "def test_quiet():\n    assert 1 + 1 == 2\n"
    )
    r = pytester.runpytest_subprocess("--eyalsec-guard-block=command")
    r.assert_outcomes(passed=1, failed=1)
    r.stdout.fnmatch_lines(["*GuardBlocked*blocked command: echo should-not-run*"])


def test_allow_command(pytester):
    pytester.makepyfile("import subprocess\ndef test_a():\n    subprocess.run(['true'], check=True)\n")
    r = pytester.runpytest_subprocess("--eyalsec-guard-block=command", "--eyalsec-guard-allow-command=^true$")
    r.assert_outcomes(passed=1)


def test_block_eval_pickle_and_network(pytester):
    pytester.makepyfile(
        "import pickle, socket\n"
        "def test_eval():\n    eval('1 + 1')\n"
        "def test_pickle():\n    pickle.loads(pickle.dumps(complex(1, 2)))\n"
        "def test_network():\n    socket.getaddrinfo('example.invalid', 80)\n"
        "def test_localhost_is_allowed():\n"
        "    s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1)\n"
        "    socket.create_connection(('127.0.0.1', s.getsockname()[1])).close(); s.close()\n"
    )
    r = pytester.runpytest_subprocess("--eyalsec-guard-block=code,deserialization,network")
    r.assert_outcomes(passed=1, failed=3)


def test_dependency_report(pytester):
    pytester.makepyfile("import os\ndef test_a():\n    os.system('true')\n")
    out = pytester.path / "deps.json"
    r = pytester.runpytest_subprocess("--eyalsec-guard-deps", f"--eyalsec-guard-deps-json={out}")
    r.assert_outcomes(passed=1)
    r.stdout.fnmatch_lines(["*what each dependency did at runtime*", "*your code*", "*commands run:*"])
    report = json.loads(out.read_text())
    assert report["tool"] == "eyalsec-guard"
    assert "true" in report["application"]["commands"]
    assert isinstance(report["dependencies"], list)
