import os
import pickle
import socket
import subprocess
import sys
import threading

import pytest

import eyalsec_guard as eg


@pytest.fixture
def guard():
    holder = {}

    def make(**kw):
        kw.setdefault("sink", lambda ev: None)
        g = eg.install(**kw)
        holder["g"] = g
        return g

    yield make
    eg.uninstall()


def cats(g):
    return [e.category for e in g.events]


def test_reports_subprocess_with_site(guard):
    g = guard()
    subprocess.run([sys.executable, "-c", "pass"], check=True)
    ev = [e for e in g.events if e.category == "command"][0]
    assert "-c pass" in ev.detail
    assert ev.site.startswith(__file__)
    assert not ev.blocked


def test_one_command_is_one_record(guard):
    # on some Python versions subprocess starts the program through os.posix_spawn
    g = guard()
    subprocess.run("true", shell=True, check=True)
    subprocess.run(["true"], check=True, close_fds=False)
    assert len([e for e in g.events if e.category == "command"]) == 2


def test_direct_posix_spawn_is_reported(guard):
    if not hasattr(os, "posix_spawn"):
        pytest.skip("no os.posix_spawn here")
    g = guard()
    pid = os.posix_spawn("/bin/sh", ["sh", "-c", "true"], os.environ)
    os.waitpid(pid, 0)
    assert [e.event for e in g.events if e.category == "command"] == ["os.posix_spawn"]


def test_reports_os_system(guard):
    g = guard()
    os.system("true")
    assert any(e.event == "os.system" and e.detail == "true" for e in g.events)


def test_blocks_command_and_allows_listed(guard):
    g = guard(block={"command"}, allow_commands=[r"^true$"])
    with pytest.raises(eg.GuardBlocked) as ei:
        subprocess.run(["sh", "-c", "echo hi"])
    assert ei.value.event.blocked and "echo hi" in ei.value.event.detail
    subprocess.run(["true"], check=True)  # allowed


def test_eval_in_app_code_is_reported(guard):
    g = guard()
    assert eval("1 + 2") == 3
    code = [e for e in g.events if e.category == "code"]
    assert code and code[0].detail == "1 + 2"


def test_stdlib_compile_is_not_reported(guard):
    g = guard()
    import collections
    collections.namedtuple("P", "x y")
    assert "code" not in cats(g)


def test_block_eval(guard):
    guard(block={"code"})
    with pytest.raises(eg.GuardBlocked):
        exec("x = 1")


def test_pickle_find_class(guard):
    g = guard()
    pickle.loads(pickle.dumps(complex(1, 2)))
    assert any(e.category == "deserialization" and e.detail == "builtins.complex" for e in g.events)


def test_imports_do_not_report_marshal(guard):
    g = guard()
    import importlib
    import email.mime.text  # noqa: F401  (fresh imports load bytecode)
    importlib.reload(email.mime.text)
    assert "deserialization" not in cats(g)


def test_network_connect_names_host(guard):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    g = guard()
    c = socket.create_connection(("localhost", port))
    c.close()
    srv.close()
    ev = [e for e in g.events if e.event == "socket.connect"][0]
    assert "localhost" in ev.detail and str(port) in ev.detail


def test_every_attempt_after_one_lookup_names_the_host(guard):
    # localhost resolves to ::1 and 127.0.0.1 on many machines; a client tries each
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port = srv.getsockname()[1]
    g = guard()
    socket.getaddrinfo("localhost", port)
    for _ in range(2):
        c = socket.socket()
        c.connect(("127.0.0.1", port))
        c.close()
    srv.close()
    evs = [e for e in g.events if e.event == "socket.connect"]
    assert [e.target for e in evs] == [f"localhost:{port}"] * 2
    assert all("localhost (127.0.0.1)" in e.detail for e in evs)


def test_network_block_allows_localhost_blocks_other(guard):
    guard(block={"network"})
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    socket.create_connection(("127.0.0.1", srv.getsockname()[1])).close()
    srv.close()
    with pytest.raises(eg.GuardBlocked):
        socket.getaddrinfo("example.invalid", 80)


def test_file_category_is_opt_in(guard, tmp_path):
    g = guard()
    (tmp_path / "a.txt").write_text("x")
    assert "file" not in cats(g)
    eg.uninstall()
    g = guard(report={"file"})
    (tmp_path / "b.txt").write_text("x")
    open(tmp_path / "b.txt").read()
    files = [e for e in g.events if e.category == "file"]
    assert len(files) == 1 and "b.txt" in files[0].detail


def test_unknown_category_rejected():
    with pytest.raises(ValueError):
        eg.Guard(block={"nope"})


def test_uninstall_stops_reporting(guard):
    g = guard()
    eg.uninstall()
    os.system("true")
    assert g.events == []


def test_threads_are_independent(guard):
    g = guard()
    t = threading.Thread(target=lambda: os.system("true"))
    t.start(); t.join()
    assert any(e.event == "os.system" for e in g.events)


def test_cli_blocks_and_exits_3(tmp_path):
    s = tmp_path / "app.py"
    s.write_text("import os\nos.system('echo pwned')\n")
    r = subprocess.run([sys.executable, "-m", "eyalsec_guard", "--block", "command", str(s)],
                       capture_output=True, text=True)
    assert r.returncode == 3, r.stderr
    assert "blocked command: echo pwned" in r.stderr and "app.py:2" in r.stderr
    assert "pwned\n" not in r.stdout


def test_cli_log_file(tmp_path):
    s = tmp_path / "app.py"
    s.write_text("print(eval('40+2'))\n")
    log = tmp_path / "ev.jsonl"
    r = subprocess.run([sys.executable, "-m", "eyalsec_guard", "--log", str(log), str(s)],
                       capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip() == "42"
    assert '"category": "code"' in log.read_text()


def test_pytest_plugin(tmp_path):
    t = tmp_path / "test_x.py"
    t.write_text("import os\ndef test_a():\n    os.system('true')\ndef test_b():\n    pass\n")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--eyalsec-guard", str(t)],
                       capture_output=True, text=True, cwd=tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "1 risky operation(s) in 1 test(s)" in r.stdout
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--eyalsec-guard-block=command", str(t)],
                       capture_output=True, text=True, cwd=tmp_path)
    assert r.returncode == 1 and "GuardBlocked" in r.stdout


def test_eval_reported_when_package_path_is_a_symlink(tmp_path):
    # Fedora/RHEL/Amazon Linux venvs: lib64 -> lib, so __file__ and frame paths differ
    import shutil
    real = tmp_path / "lib"
    shutil.copytree(os.path.dirname(os.path.dirname(eg.__file__)), real / "pkgs",
                    ignore=shutil.ignore_patterns("__pycache__"))
    (tmp_path / "lib64").symlink_to(real)
    app = tmp_path / "app.py"
    app.write_text("print(eval('6*7'))\n")
    log = tmp_path / "ev.jsonl"
    env = dict(os.environ, PYTHONPATH=str(tmp_path / "lib64" / "pkgs"))
    r = subprocess.run([sys.executable, "-m", "eyalsec_guard", "--log", str(log), str(app)],
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0 and r.stdout.strip() == "42", r.stderr
    rec = log.read_text()
    assert '"category": "code"' in rec
    assert '"site": "' + str(app) + ':1 in <module>"' in rec, rec
