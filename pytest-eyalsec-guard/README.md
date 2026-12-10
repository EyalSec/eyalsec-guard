# pytest-eyalsec-guard

**pytest plugin: fail a test when the code under test runs a shell command,
`eval`/`exec`, an unsafe deserialization or an unexpected network call, and see
what each installed dependency did during the run.** By
[EyalSec](https://eyalsec.com), the makers of es-python. MIT licensed, pure
Python, Python 3.9 to 3.14, pytest 7 and later.

```bash
pip install pytest-eyalsec-guard
pytest --eyalsec-guard                              # list risky operations per test
pytest --eyalsec-guard-block=command,code,network   # fail a test that performs one
pytest --eyalsec-guard-deps                         # what each dependency did
```

It is the pytest face of [eyalsec-guard](https://github.com/EyalSec/eyalsec-guard),
which uses Python's own audit hooks ([PEP 578](https://peps.python.org/pep-0578/))
to see the operation itself: no mocks, no monkeypatching, no change to the code
under test.

## How do I run security checks while my Python tests run?

Add one option to the pytest command you already have:

```bash
pytest --eyalsec-guard
```

```text
============================ eyalsec-guard ============================
2 risky operation(s) in 1 test(s):
  tests/test_report.py::test_export
    command         sh -c convert in.png out.pdf
    network         api.example.com (93.184.215.14):443
```

Each line is an operation a test really performed, with the category and the
detail. The test's own report section also carries the file and line.

## How do I find security bugs with pytest?

Turn the list into a gate. A blocked operation raises `GuardBlocked` at the
line that tried it, so the test fails with a traceback that points at the bug:

```bash
pytest --eyalsec-guard-block=command,code,deserialization,network \
       --eyalsec-guard-allow-command '^git$'
```

```python
# test_render.py
def test_render_user_template():
    render("{{ 7 * 7 }}")        # fails if render() reaches eval, exec or a shell
```

| Option | What it does |
|--------|--------------|
| `--eyalsec-guard` | record shell commands, `eval`/`exec`, pickle loads and connections per test |
| `--eyalsec-guard-report=LIST` | categories to record: `command`, `code`, `deserialization`, `network`, `file`, `native`, or `all` |
| `--eyalsec-guard-block=LIST` | categories to block; a blocked operation fails the test |
| `--eyalsec-guard-allow-command=REGEX` | a command that is never blocked; repeatable |
| `--eyalsec-guard-deps` | report what each installed dependency did during the run |
| `--eyalsec-guard-deps-json=FILE` | write that report as JSON |

Connections to `localhost` are allowed when `network` is blocked, so tests that
talk to a local test server keep passing.

## How do I see what a Python dependency does when it runs?

```bash
pytest --eyalsec-guard-deps
pytest --eyalsec-guard-deps-json=deps.json
```

```text
eyalsec-guard: what each dependency did at runtime
  urllib3 2.5.0  (1 operation)
    hosts contacted:
      api.example.com:443
    reached through: requests
  your code  (1 operation)
    commands run:
      uname -p
```

One block per installed distribution: commands run, hosts contacted, native
libraries loaded, code evaluated, classes unpickled and files touched. The
whole session is recorded, imports included. Keep `deps.json` from a known-good
run and diff it when a dependency is added or upgraded.

## With es-python

eyalsec-guard shows what the code under test did. es-python is runtime
application self-protection (RASP) and interactive application security
testing (IAST) for Python, made by EyalSec. It runs your Django, Flask or
FastAPI application, worker, script or test suite unchanged and reports or
blocks SQL injection, command injection, insecure deserialization, path
traversal and SSRF at the operation. Run the same suite with
`es-python -m pytest` to see which request values reached those operations:
[security testing for Python](https://eyalsec.com/docs/python-security-testing).

## Already have eyalsec-guard?

Then you already have this plugin: `pip install eyalsec-guard` registers it.
`pytest-eyalsec-guard` is the same plugin under the name pytest users look
for, and installing both registers it once.

## License

MIT. Issues and pull requests: [EyalSec/eyalsec-guard](https://github.com/EyalSec/eyalsec-guard).
