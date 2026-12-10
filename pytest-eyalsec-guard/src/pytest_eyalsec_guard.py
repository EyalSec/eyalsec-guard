"""pytest-eyalsec-guard: the eyalsec-guard pytest plugin under its pytest name.

Installing this package installs eyalsec-guard, whose pytest plugin adds the
``--eyalsec-guard*`` options. This module re-exports what a test suite may
want to import.

    pytest --eyalsec-guard                              # what each test did
    pytest --eyalsec-guard-block=command,code,network   # fail a test that does it
    pytest --eyalsec-guard-deps                         # what each dependency did
"""

from eyalsec_guard import CATEGORIES, Event, Guard, GuardBlocked

__all__ = ["CATEGORIES", "Event", "Guard", "GuardBlocked", "__version__"]
__version__ = "0.2.0"
