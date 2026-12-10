"""The per-dependency runtime report, tested with tiny fake installed distributions."""

import importlib
import json
import os
import socket
import subprocess
import sys
import textwrap

import pytest

import eyalsec_guard as eg
from eyalsec_guard.deps import APPLICATION, DistributionIndex

FAKEDEP = '''
import ctypes
import os
import pickle
import socket
import subprocess


def run_command():
    return subprocess.run(["echo", "from-fakedep"], capture_output=True, check=True).stdout


def shell(cmd):
    return os.system(cmd)


def connect(port):
    socket.create_connection(("localhost", port)).close()


def evaluate(text):
    return eval(text)


def unpickle(data):
    return pickle.loads(data)


def read(path):
    with open(path) as fh:
        return fh.read()


def write(path):
    with open(path, "w") as fh:
        fh.write("x")


def load_native(name):
    return ctypes.CDLL(name)


def call(fn):
    return fn()
'''

WRAPDEP = '''
import fakedep


def go():
    return fakedep.run_command()
'''


def make_dist(site, name, version, source, record=True, top_level=False):
    """Lay out an installed distribution the way pip does: package + .dist-info."""
    pkg = site / name
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text(textwrap.dedent(source))
    info = site / f"{name}-{version}.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    if record:
        (info / "RECORD").write_text(
            f"{name}/__init__.py,,\n{name}-{version}.dist-info/METADATA,,\n{name}-{version}.dist-info/RECORD,,\n"
        )
    if top_level:
        (info / "top_level.txt").write_text(name + "\n")
    return pkg


@pytest.fixture
def site(tmp_path, monkeypatch):
    """A site-packages directory on sys.path holding fakedep 1.2.3 and wrapdep 0.5."""
    site = tmp_path / "venv" / "lib" / "site-packages"
    site.mkdir(parents=True)
    make_dist(site, "fakedep", "1.2.3", FAKEDEP)
    make_dist(site, "wrapdep", "0.5", WRAPDEP)
    monkeypatch.syspath_prepend(str(site))
    importlib.invalidate_caches()
    yield site
    for mod in ("fakedep", "wrapdep", "legacydep"):
        sys.modules.pop(mod, None)


@pytest.fixture
def guard(site, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    g = eg.install(dependencies=True, project=str(project), sink=lambda ev: None)
    yield g
    eg.uninstall()


def entry(report, name):
    return [d for d in report["dependencies"] if d["name"] == name][0]


def test_command_is_attributed_to_the_distribution(guard):
    import fakedep

    assert fakedep.run_command() == b"from-fakedep\n"
    ev = [e for e in guard.events if e.category == "command"][0]
    assert ev.distribution == "fakedep" and ev.via == []
    assert ev.target == "echo from-fakedep"
    assert "fakedep" in ev.site  # the dependency's own line is the site
    dep = entry(guard.dependency_report(), "fakedep")
    assert dep["version"] == "1.2.3"
    assert dep["commands"] == ["echo from-fakedep"]


def test_your_own_code_is_not_a_dependency(guard):
    os.system("true")
    ev = [e for e in guard.events if e.event == "os.system"][0]
    assert ev.distribution == ""
    report = guard.dependency_report()
    assert report["application"]["name"] == APPLICATION
    assert "true" in report["application"]["commands"]
    assert all("true" not in d["commands"] for d in report["dependencies"])


def test_callback_into_your_code_is_yours(guard):
    import fakedep

    fakedep.call(lambda: os.system("true"))
    ev = [e for e in guard.events if e.event == "os.system"][0]
    assert ev.distribution == ""


def test_call_through_another_distribution(guard):
    import wrapdep

    wrapdep.go()
    ev = [e for e in guard.events if e.category == "command"][0]
    assert ev.distribution == "fakedep" and ev.via == ["wrapdep"]
    assert entry(guard.dependency_report(), "fakedep")["called_through"] == ["wrapdep"]


def test_hosts_contacted(guard):
    import fakedep

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    fakedep.connect(port)
    srv.close()
    assert entry(guard.dependency_report(), "fakedep")["hosts"] == [f"localhost:{port}"]


def test_code_evaluated_and_classes_unpickled(guard):
    import pickle

    import fakedep

    assert fakedep.evaluate("6 * 7") == 42
    fakedep.unpickle(pickle.dumps(complex(1, 2)))
    dep = entry(guard.dependency_report(), "fakedep")
    assert dep["code_evaluated"] == ["6 * 7"]
    assert dep["classes_unpickled"] == ["builtins.complex"]


def test_files_outside_the_project(guard, tmp_path):
    import fakedep

    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    inside = tmp_path / "project" / "data.txt"
    inside.write_text("data")
    guard.events.clear()
    assert fakedep.read(str(outside)) == "secret"
    assert fakedep.read(str(inside)) == "data"
    fakedep.write(str(tmp_path / "project" / "out.txt"))
    files = [e.detail for e in guard.events if e.category == "file" and e.distribution == "fakedep"]
    assert files == [f"{outside} (r)", f"{tmp_path / 'project' / 'out.txt'} (w)"]


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="loads libc by its Linux name")
def test_native_library_loaded(guard):
    import fakedep

    fakedep.load_native("libc.so.6")
    assert entry(guard.dependency_report(), "fakedep")["native_libraries"] == ["libc.so.6"]


def test_blocking_names_the_distribution(site, tmp_path):
    import fakedep

    eg.install(dependencies=True, project=str(tmp_path), block={"command"}, sink=lambda ev: None)
    try:
        with pytest.raises(eg.GuardBlocked) as ei:
            fakedep.shell("echo should-not-run")
    finally:
        eg.uninstall()
    assert ei.value.event.distribution == "fakedep" and ei.value.event.blocked


def test_report_text(guard):
    import fakedep

    fakedep.run_command()
    fakedep.evaluate("1 + 1")
    text = guard.format_dependency_report()
    assert "fakedep 1.2.3  (2 operations)" in text
    assert "commands run:" in text and "echo from-fakedep" in text
    assert "code evaluated:" in text


def test_report_needs_dependencies_mode():
    with pytest.raises(RuntimeError):
        eg.Guard(sink=lambda ev: None).dependency_report()


def test_events_carry_distribution_in_json(guard):
    import fakedep

    fakedep.run_command()
    rec = json.loads([e for e in guard.events if e.category == "command"][0].to_json())
    assert rec["distribution"] == "fakedep" and rec["target"] == "echo from-fakedep"


# -- the index ----------------------------------------------------------------

def test_index_maps_files_to_distributions(site):
    idx = DistributionIndex(paths=[str(site)]).build()
    assert idx.lookup(str(site / "fakedep" / "__init__.py")) == "fakedep"
    assert idx.version("fakedep") == "1.2.3"
    assert idx.lookup(str(site / "nothing" / "here.py")) is None
    assert idx.lookup("<string>") is None


def test_index_falls_back_to_the_top_level_package(site):
    # a file the installer did not list (generated later) still belongs to its package
    extra = site / "fakedep" / "generated.py"
    extra.write_text("x = 1\n")
    # a distribution with no file list at all, only top_level.txt
    make_dist(site, "legacydep", "0.1", "x = 1\n", record=False, top_level=True)
    idx = DistributionIndex(paths=[str(site)]).build()
    assert idx.lookup(str(extra)) == "fakedep"
    assert idx.lookup(str(site / "legacydep" / "__init__.py")) == "legacydep"


def test_index_does_not_guess_inside_a_shared_namespace(tmp_path):
    site = tmp_path / "site-packages"
    for name in ("ns-one", "ns-two"):
        mod = name.replace("ns-", "")
        (site / "ns" / mod).mkdir(parents=True)
        (site / "ns" / mod / "__init__.py").write_text("")
        info = site / f"{name}-1.0.dist-info"
        info.mkdir()
        (info / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n")
        (info / "RECORD").write_text(f"ns/{mod}/__init__.py,,\n")
    idx = DistributionIndex(paths=[str(site)]).build()
    assert idx.lookup(str(site / "ns" / "one" / "__init__.py")) == "ns-one"
    assert idx.lookup(str(site / "ns" / "two" / "__init__.py")) == "ns-two"
    assert idx.lookup(str(site / "ns" / "unlisted.py")) is None


# -- command line and pytest ----------------------------------------------------

def run(args, site, cwd):
    env = dict(os.environ, PYTHONPATH=str(site) + os.pathsep + os.environ.get("PYTHONPATH", ""))
    return subprocess.run([sys.executable] + args, capture_output=True, text=True, env=env, cwd=cwd)


def test_cli_deps_report(site, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    app = project / "app.py"
    app.write_text("import fakedep, os\nfakedep.run_command()\nfakedep.evaluate('2 + 2')\nos.system('true')\n")
    out = project / "deps.json"
    r = run(["-m", "eyalsec_guard", "--deps-json", str(out), str(app)], site, project)
    assert r.returncode == 0, r.stderr
    assert "what each dependency did at runtime" in r.stderr
    assert "fakedep 1.2.3" in r.stderr and "echo from-fakedep" in r.stderr
    assert '"category"' not in r.stderr  # the report replaces the per-event lines
    report = json.loads(out.read_text())
    dep = entry(report, "fakedep")
    assert dep["commands"] == ["echo from-fakedep"] and dep["code_evaluated"] == ["2 + 2"]
    assert report["application"]["commands"] == ["true"]
    assert report["project"] == str(project.resolve())


def test_cli_deps_json_to_stdout(site, tmp_path):
    app = tmp_path / "app.py"
    app.write_text("import fakedep\nfakedep.run_command()\n")
    r = run(["-m", "eyalsec_guard", "--deps-json", "-", str(app)], site, tmp_path)
    assert r.returncode == 0, r.stderr
    assert entry(json.loads(r.stdout), "fakedep")["commands"] == ["echo from-fakedep"]


def test_cli_deps_report_survives_sys_exit(site, tmp_path):
    app = tmp_path / "app.py"
    app.write_text("import fakedep, sys\nfakedep.run_command()\nsys.exit(7)\n")
    r = run(["-m", "eyalsec_guard", "--deps", str(app)], site, tmp_path)
    assert r.returncode == 7
    assert "echo from-fakedep" in r.stderr


def test_pytest_deps_report(site, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    t = project / "test_x.py"
    t.write_text("import fakedep\n\ndef test_a():\n    assert fakedep.run_command()\n")
    out = project / "deps.json"
    r = run(["-m", "pytest", "-q", "-p", "no:cacheprovider", "--eyalsec-guard-deps",
             f"--eyalsec-guard-deps-json={out}", str(t)], site, project)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "what each dependency did at runtime" in r.stdout
    assert "fakedep 1.2.3" in r.stdout
    assert entry(json.loads(out.read_text()), "fakedep")["commands"] == ["echo from-fakedep"]


def test_pytest_deps_sees_import_time_and_blocks_only_in_tests(site, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    # the dependency acts when the test module imports it: reported, never blocked
    (project / "test_y.py").write_text(
        "import fakedep\nfakedep.shell('true')\n\n"
        "def test_blocked():\n    fakedep.shell('echo should-not-run')\n"
    )
    r = run(["-m", "pytest", "-q", "-p", "no:cacheprovider", "--eyalsec-guard-deps",
             "--eyalsec-guard-block=command", str(project)], site, project)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "GuardBlocked" in r.stdout
    assert "should-not-run\n" not in r.stdout.replace("echo should-not-run", "")
    assert "true" in r.stdout and "fakedep 1.2.3" in r.stdout
