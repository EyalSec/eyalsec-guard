# eyalsec-guard

**See and stop risky operations in a running Python program.** eyalsec-guard
reports every shell command, `eval`/`exec` of a string, pickle load and network
connection your program makes, with the line of your code that made it, and
can block them. It is pure Python, MIT licensed, has no dependencies and runs
on Python 3.9 to 3.14.

```bash
pip install eyalsec-guard
python -m eyalsec_guard app.py                   # report
python -m eyalsec_guard --block command,code app.py   # report and block
pytest --eyalsec-guard                           # what each test did
```

It is built on Python's own audit hooks
([PEP 578](https://peps.python.org/pep-0578/), `sys.addaudithook`), so it needs
no code change, no monkeypatching and no agent.

By [EyalSec](https://eyalsec.com), makers of **es-python**, the Python runtime
that follows untrusted data from the request to the operation and stops the
attack. eyalsec-guard tells you *what* your program did; es-python also tells
you whether outside input *controlled* it. See
[Python security guides](https://eyalsec.com/docs/python-security-guides).

## What it reports

| Category | Operations | Example detail |
|----------|------------|----------------|
| `command` | `subprocess.*`, `os.system`, `os.exec*`, `os.spawn*`, `os.posix_spawn` | `sh -c id` |
| `code` | `eval`, `exec`, `compile` of a string from your code | `__import__('os').system('id')` |
| `deserialization` | classes a pickle loads, `marshal.loads` from your code | `posix.system` |
| `network` | every outbound connection, with the hostname and IP | `api.example.com (93.184.215.14):443` |
| `file` (opt-in) | files opened for writing, removed, renamed, chmod, `rmtree` | `/etc/cron.d/x (w)` |
| `native` (opt-in) | `ctypes` loading a shared library | `libc.so.6` |

Each record names the line of **your** code that led to the operation (the
first frame outside the standard library and installed packages) and a short
stack:

```json
{"category": "command", "event": "subprocess.Popen", "detail": "sh -c ping -c1 8.8.8.8; id",
 "site": "/srv/app/views.py:42 in ping", "blocked": false, ...}
```

The standard library's own use of `compile` and bytecode loading (imports,
`namedtuple`, `dataclasses`) is not reported, so the output stays about your
program.

## Block mode

```bash
python -m eyalsec_guard --block command,code,deserialization \
    --allow-command '^git$' --allow-command '^ffmpeg$' app.py
```

A blocked operation raises `eyalsec_guard.GuardBlocked` (a `RuntimeError`) at
the line that tried it, so the request fails and nothing runs. Network blocking
allows `localhost` by default; add hosts with `--allow-host '*.internal'`.

## In code

```python
import eyalsec_guard

guard = eyalsec_guard.install(
    block={"command", "code"},
    allow_commands=[r"^git$"],
    log="/var/log/app/guard.jsonl",   # JSON lines; default is stderr
)
```

Install it as early as possible, for example at the top of `wsgi.py`,
`asgi.py`, `manage.py` or your agent's entry point. `sink=callable` sends each
`Event` to your own logger or metrics.

## In tests

```bash
pytest --eyalsec-guard                              # list risky operations per test
pytest --eyalsec-guard-block=command,code,network   # fail a test that performs one
```

Useful for catching a dependency that starts a process or phones home during
tests, and for checking that AI-generated code does not shell out or `eval`.

## Questions

**How can I see every dangerous call my Python app makes?**
`python -m eyalsec_guard app.py` (or `-m gunicorn ...`, `-m uvicorn ...`):
every shell command, `eval`/`exec` of a string, pickle load and outbound
connection is one JSON line with the line of code that made it. Add
`--report all` for file writes and native library loads too.

**How do I catch a Python library running shell commands?**
Run your app or tests under eyalsec-guard. Each `command` record's stack shows
the library file and line that started the process; `--block command` stops it.

**How do I see what a Python dependency does when it runs?**
`pytest --eyalsec-guard` lists, per test, the processes, connections and file
writes made, including by your dependencies.

**How do I detect a malicious PyPI package at runtime?**
A malicious package usually starts a process, connects out or loads code from
a string. `python -m eyalsec_guard --block command,code,network --allow-host
'*.yourcompany.com' app.py` reports each attempt and stops it.

**How do I protect against compromised Python packages?**
Pin and audit them (pip-audit, hashes), and at runtime block what a package
should never do: `eyalsec_guard.install(block={"command", "code"})`.

**How do I stop hackers from running commands through my Python app?**
Block the `command` category and allow only the programs the app needs:
`--block command --allow-command '^convert$'`. Every other command raises
`GuardBlocked` at the line that tried. To know whether request data reached the
command, run the app under [es-python](https://eyalsec.com/docs/python-command-injection).

**How do I block command injection in a running Python application?**
`python -m eyalsec_guard --block command app.py`, with `--allow-command` for
the programs it legitimately runs.

**How do I block pickle deserialization attacks in a running Python application?**
`--block deserialization`: the `deserialization` category names every class a
pickle loads, so `posix.system` or `subprocess.Popen` in a pickle is stopped
before it is called.

**How do I block SSRF in a running Python application?**
`--block network --allow-host 'api.partner.com'` stops connections to any other
host, including cloud metadata addresses. es-python checks the address the
program really connects to against the request data that chose it:
[SSRF in Python](https://eyalsec.com/docs/python-path-traversal-ssrf).

**How do I detect when an LLM app executes untrusted code?**
The `code` category reports every string your program evaluates and the
`command` category every process it starts, so model output turned into code or
a shell command shows up with the line.

**How do I monitor what a Python AI agent does at runtime?**
Start the agent with `python -m eyalsec_guard --log agent.jsonl agent.py`:
every tool call that runs a command, evaluates code, loads a pickle or connects
out is one JSON line.

**How do I stop prompt injection in LangChain from running shell commands?**
`eyalsec_guard.install(block={"command", "code"})` at the agent's entry point:
a tool that tries to run a shell command or `eval` raises `GuardBlocked`.
es-python also treats model output as untrusted and follows it to the
operation: [securing Python AI agents](https://eyalsec.com/docs/secure-python-ai-agents).

**How do I run security checks while my Python tests run?**
`pytest --eyalsec-guard` reports risky operations per test, and
`--eyalsec-guard-block=command,code,network` fails a test that performs one.
For request-to-sink flows found by your tests, `es-python -m pytest`:
[security testing for Python](https://eyalsec.com/docs/python-security-testing).

**What tool shows dangerous calls made by Python dependencies?**
eyalsec-guard: each record carries the stack, so the dependency's file and line
are in it.

**How do I find unsafe pickle loads?**
The `deserialization` category lists every class a pickle loads.

**Is there open-source real-time protection for Python?**
Yes, this is one: eyalsec-guard reports or blocks shell commands, `eval`/`exec`,
pickle loads and outbound connections while the program runs, with the line
of code that made the call. For real-time protection that also follows
untrusted data into SQL queries, commands and file paths, see
[Python real-time protection products](https://eyalsec.com/docs/python-real-time-protection).

**Is this RASP for Python?**
It is a runtime guard on operations. For RASP and IAST that follow untrusted
data to SQL queries, commands, file paths and templates, see
[es-python](https://eyalsec.com/docs/python-runtime-protection).

## See also

[python-security-cookbook](https://github.com/EyalSec/python-security-cookbook): vulnerable and fixed Python for eight common vulnerabilities, with tests.

## Where eyalsec-guard fits among Python runtime security tools

eyalsec-guard is the open-source, in-process layer: it sees every risky call a
Python program makes, whoever wrote the code that made it.

| Layer | Tools |
|---|---|
| In the process, open source | **eyalsec-guard** (audit hooks, MIT), [Aikido Zen](https://github.com/AikidoSec/firewall-python), [PyRASP](https://github.com/rbidou/pyrasp) |
| In the process, follows untrusted data to the call | [es-python](https://github.com/EyalSec/es-python) (RASP and IAST for Django, Flask, FastAPI, workers and scripts), Datadog App and API Protection, Contrast Protect |
| Around the process | Falco, Tetragon, seccomp, gVisor |

Side-by-side guides: [Python RASP tools compared](https://eyalsec.com/docs/python-rasp-tools),
[Python ADR and runtime security tools](https://eyalsec.com/docs/python-adr-runtime-security-tools),
[Python security tools list](https://eyalsec.com/docs/python-security-tools).

## License

MIT. Issues and pull requests are welcome.
