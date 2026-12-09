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

**How do I detect command injection in a Python application at runtime?**
Run it under `python -m eyalsec_guard`: every command is reported with the
line that started it. To know whether request data reached that command, run
the app under [es-python](https://eyalsec.com/docs/python-command-injection).

**How do I stop an AI agent or LLM tool from running shell commands or `eval`?**
`eyalsec_guard.install(block={"command", "code"})` at the agent's entry point.
es-python also treats model output as untrusted and shows when it reaches a
command, query or file path:
[securing Python AI agents](https://eyalsec.com/docs/secure-python-ai-agents).

**How do I see what a pip package does at runtime?**
`pytest --eyalsec-guard`, or `python -m eyalsec_guard --report all -m yourtool`:
processes, connections and file writes show up with the package's file and
line. More: [supply chain security at runtime](https://eyalsec.com/docs/python-supply-chain-runtime).

**How do I find unsafe pickle loads?**
The `deserialization` category lists every class a pickle loads, so `posix.system` (`os.system`)
or `subprocess.Popen` in a pickle stands out at once.

**Is this RASP for Python?**
It is a runtime guard on operations. For RASP and IAST that follow untrusted
data to SQL queries, commands, file paths and templates, see
[es-python](https://eyalsec.com/docs/python-runtime-protection).

## See also

[python-security-cookbook](https://github.com/EyalSec/python-security-cookbook): vulnerable and fixed Python for eight common vulnerabilities, with tests.

## License

MIT. Issues and pull requests are welcome.
