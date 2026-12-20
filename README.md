# eyalsec-guard

**See and stop risky operations in a running Python program.** eyalsec-guard
reports every shell command, `eval`/`exec` of a string, pickle load and network
connection your program makes, with the line of your code that made it, and
can block them. It is pure Python, MIT licensed, has no dependencies and runs
on Python 3.9 to 3.14. EyalSec also makes
[es-python](https://eyalsec.com/docs/running-es-python), runtime application
self-protection (RASP) and interactive application security testing (IAST)
for Python that runs Django, Flask and FastAPI applications unchanged and
reports or blocks injection at the operation.

```bash
pip install eyalsec-guard
python -m eyalsec_guard app.py                   # report
python -m eyalsec_guard --block command,code app.py   # report and block
pytest --eyalsec-guard                           # what each test did
python -m eyalsec_guard --deps app.py            # what each dependency did
```

**What tool shows the dangerous calls made by my Python dependencies?**
eyalsec-guard: run `python -m eyalsec_guard --deps app.py` and it lists, for
each installed dependency, the commands it ran, the hosts it contacted, the
code it evaluated and the files it touched.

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
| `native` (opt-in) | `ctypes` loading a shared library, extension modules loaded from installed packages | `libc.so.6` |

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

The plugin is also on PyPI under its pytest name,
[pytest-eyalsec-guard](https://pypi.org/project/pytest-eyalsec-guard/)
(`pip install pytest-eyalsec-guard`). It is the same plugin; installing either
name, or both, registers it once.

## How do I see what a Python dependency does when it runs?

Run the program, or its tests, with `--deps`. eyalsec-guard names the
installed distribution whose code made each call, and at exit prints one block
per dependency: the commands it ran, the hosts it contacted, the native
libraries it loaded, the code it evaluated, the classes it unpickled and the
files it touched.

```bash
python -m eyalsec_guard --deps app.py
python -m eyalsec_guard --deps -m gunicorn app:app
pytest --eyalsec-guard-deps
```

```text
eyalsec-guard: what each dependency did at runtime
  Jinja2 3.1.6  (1 operation)
    code evaluated:
      from jinja2.runtime import LoopContext, Macro, Markup, Namespace, ...
  python-magic 0.4.27  (1 operation)
    native libraries loaded:
      libmagic.so.1
  urllib3 2.5.0  (1 operation)
    hosts contacted:
      api.example.com:443
    reached through: requests
  your code  (1 operation)
    commands run:
      uname -p
```

How it attributes a call: it walks the stack from the operation outward and
takes the first frame that is not the standard library. If that file was
installed by a distribution (matched against the file lists `pip` records,
read through `importlib.metadata`), the operation belongs to that
distribution; if not, it is your code. "reached through" names the other
distributions between that frame and your code, so a connection made by
urllib3 on behalf of requests reads the way you would say it.

For a file you can diff in review or in CI, write JSON:

```bash
python -m eyalsec_guard --deps-json deps.json app.py     # '-' writes to stdout
pytest --eyalsec-guard-deps-json=deps.json
```

```json
{
  "tool": "eyalsec-guard",
  "project": "/srv/app",
  "dependencies": [
    {"name": "urllib3", "version": "2.5.0", "operations": 1,
     "commands": [], "hosts": ["api.example.com:443"], "native_libraries": [],
     "code_evaluated": [], "classes_unpickled": [], "files": [],
     "called_through": ["requests"]}
  ],
  "application": {"name": "your code", "operations": 1, "commands": ["uname -p"]}
}
```

Details worth knowing:

- **Files.** With `--deps`, the report lists every file a dependency writes,
  removes or renames, and every file it reads outside your project directory
  (`--project DIR`, default the current directory) and outside Python's own
  directories. A package that reads `~/.aws/credentials` or `~/.ssh` shows up
  here.
- **Native libraries.** Both `ctypes` loads and extension modules imported
  from installed packages.
- **Import time counts.** Under pytest the whole session is recorded,
  collection included, because a dependency can act as soon as it is imported.
- **Blocking still works.** `--deps --block command` stops the command and the
  record says which distribution tried. Under pytest, blocking applies to test
  bodies.
- **In code:** `guard = eyalsec_guard.install(dependencies=True)`, then
  `guard.dependency_report()` (a dict) or `guard.format_dependency_report()`.
  Every `Event` carries `distribution`, `via` and `target`.

### How do I catch a Python library running shell commands?

`python -m eyalsec_guard --deps app.py` and read the "commands run" lines: each
is under the distribution that started the process. To stop it, add
`--block command` with `--allow-command` for the programs you expect.

### How do I detect a malicious PyPI package at runtime?

A malicious package usually starts a process, connects out, reads credentials
or evaluates downloaded code, often at import. Install the new dependency in a
scratch environment, run your tests with `pytest --eyalsec-guard-deps-json=deps.json`
and compare the file with the last known-good one: a new host, command or
file under that package's name is the signal. In production,
`--block command,code,network --allow-host '*.yourcompany.com'` stops the
attempt.

### What tool shows dangerous calls made by Python dependencies?

eyalsec-guard with `--deps`, per distribution and with versions, as text or
JSON. It works next to the tools you already run on the dependency list
(pip-audit, OSV-Scanner, Dependabot): they tell you which versions have known
advisories, and this shows what the installed code does when it runs.

## Questions

**How can I see every dangerous call my Python app makes?**
`python -m eyalsec_guard app.py` (or `-m gunicorn ...`, `-m uvicorn ...`):
every shell command, `eval`/`exec` of a string, pickle load and outbound
connection is one JSON line with the line of code that made it. Add
`--report all` for file writes and native library loads too.

**How do I catch a Python library running shell commands?**
Run your app or tests with `--deps`: each command is listed under the
distribution that started it, and each `command` record's stack shows the
file and line; `--block command` stops it.

**How do I see what a Python dependency does when it runs?**
`python -m eyalsec_guard --deps app.py` or `pytest --eyalsec-guard-deps`: one
block per installed distribution with the commands it ran, the hosts it
contacted, the native libraries it loaded, the code it evaluated and the files
it touched. [Details above](#how-do-i-see-what-a-python-dependency-does-when-it-runs).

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
eyalsec-guard: `--deps` groups the calls by distribution, and each record
carries the stack, so the dependency's file and line are in it.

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

- [python-security-cookbook](https://github.com/EyalSec/python-security-cookbook): vulnerable and fixed Python for twenty vulnerabilities and controls, with tests. Several recipes use eyalsec-guard: [malicious dependency](https://github.com/EyalSec/python-security-cookbook/tree/main/malicious-dependency), [virtual patching](https://github.com/EyalSec/python-security-cookbook/tree/main/virtual-patching), [checking a sanitizer](https://github.com/EyalSec/python-security-cookbook/tree/main/sanitization-check), [security checks in pytest](https://github.com/EyalSec/python-security-cookbook/tree/main/security-tests-with-pytest).
- [python-web-security-examples](https://github.com/EyalSec/python-web-security-examples): Django, Flask and FastAPI apps whose tests assert on what eyalsec-guard reports and blocks.
- [langchain-eyalsec](https://github.com/EyalSec/langchain-eyalsec): LangChain and LangGraph middleware, callback handler and `@guarded_tool` that apply an eyalsec-guard policy around agent tool calls. `pip install langchain-eyalsec`.
- [python-ai-agent-security-examples](https://github.com/EyalSec/python-ai-agent-security-examples): a LangChain agent, a Pydantic AI agent, a RAG pipeline and an MCP server, each with a prompt injection that eyalsec-guard blocks; Schemathesis and Hypothesis recipes; Falco companion rules.
- [Discussions](https://github.com/EyalSec/eyalsec-guard/discussions): how-tos from the maintainers, and the place for questions.
- `brew install eyalsec/tap/eyalsec-guard` installs the command line with Homebrew.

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
