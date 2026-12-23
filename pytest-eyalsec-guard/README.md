# pytest-eyalsec-guard

**pytest-eyalsec-guard is replaced by [es-python](https://pypi.org/project/es-python/).** es-python is real-time protection (RASP and IAST) for Python: it runs your program unchanged, follows untrusted data to SQL queries, commands, file paths, deserializers and outbound requests, and reports or blocks the operation at that line.

```bash
pip install es-python
es-python --conf default app.py    # run your program protected
es-python web                      # open your dashboard, already signed in
```

No sign-up is needed first, and the first month is free with no card. Guide: [Install es-python with one command](https://eyalsec.com/docs/install-package-manager).

## Moving from pytest-eyalsec-guard

| You ran | Run now |
|---|---|
| `pytest --eyalsec-guard` | `es-python -m pytest` |
| `pytest --eyalsec-guard-block=command,code,network` | `es-python --conf default -m pytest` |

pytest-eyalsec-guard keeps installing and working for projects that pin it. Version 0.2.1 is its last release.

Questions: support@eyalsec.com. MIT licensed.
