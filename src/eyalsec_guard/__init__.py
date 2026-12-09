"""eyalsec-guard: see and stop risky operations in a running Python program.

eyalsec-guard installs one PEP 578 audit hook (``sys.addaudithook``) and turns
the interpreter's audit events into readable records: which shell command ran,
which string was evaluated as code, which class a pickle loaded, which host the
program connected to, and the line of your code that did it. In block mode it
stops the operation by raising :class:`GuardBlocked` at that line.

    import eyalsec_guard
    eyalsec_guard.install(block={"command", "code"}, allow_commands=[r"^git$"])

For the full picture of whether untrusted input reached the operation (taint
tracking from request to sink, with the value and severity), run the program
under es-python: https://eyalsec.com/docs/python-security-guides
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import sysconfig
import threading
import time
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable, List, Optional, Sequence

__all__ = [
    "CATEGORIES", "DEFAULT_CATEGORIES", "Event", "Guard", "GuardBlocked",
    "install", "uninstall", "active", "__version__",
]
__version__ = "0.1.2"

#: Every category eyalsec-guard knows.
CATEGORIES = ("command", "code", "deserialization", "network", "file", "native")
#: Categories reported when none are named.
DEFAULT_CATEGORIES = frozenset({"command", "code", "deserialization", "network"})

_EVENT_CATEGORY = {
    "subprocess.Popen": "command",
    "os.system": "command",
    "os.exec": "command",
    "os.posix_spawn": "command",
    "os.spawn": "command",
    "os.startfile": "command",
    "compile": "code",
    "pickle.find_class": "deserialization",
    "marshal.loads": "deserialization",
    "marshal.load": "deserialization",
    "socket.connect": "network",
    "socket.getaddrinfo": "network",
    "urllib.Request": "network",
    "open": "file",
    "os.remove": "file",
    "os.rename": "file",
    "os.chmod": "file",
    "shutil.rmtree": "file",
    "ctypes.dlopen": "native",
}

# realpath: in many venvs lib64 is a symlink to lib, and frames carry either spelling
_PKG_DIR = os.path.realpath(os.path.dirname(os.path.abspath(__file__))) + os.sep


def _std_dirs() -> tuple:
    dirs = set()
    for key in ("stdlib", "platstdlib"):
        p = sysconfig.get_paths().get(key)
        if p:
            dirs.add(os.path.realpath(p) + os.sep)
    return tuple(dirs)


def _lib_dirs() -> tuple:
    dirs = set()
    for key in ("purelib", "platlib"):
        p = sysconfig.get_paths().get(key)
        if p:
            dirs.add(os.path.realpath(p) + os.sep)
    for p in sys.path:
        if p.endswith(("site-packages", "dist-packages")):
            dirs.add(os.path.realpath(p) + os.sep)
    return tuple(dirs)


class GuardBlocked(RuntimeError):
    """Raised at the call site when eyalsec-guard blocks an operation."""

    def __init__(self, event: "Event"):
        self.event = event
        super().__init__(f"eyalsec-guard blocked {event.category}: {event.detail}")


@dataclass
class Event:
    """One risky operation the program performed."""

    category: str
    event: str
    detail: str
    site: str
    stack: List[str] = field(default_factory=list)
    blocked: bool = False
    time: float = 0.0
    pid: int = 0
    thread: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str)


def _short(v, n: int = 300) -> str:
    if isinstance(v, (bytes, bytearray)):
        v = bytes(v).decode("utf-8", "replace")
    s = v if isinstance(v, str) else repr(v)
    return s if len(s) <= n else s[: n - 3] + "..."


class Guard:
    """A policy: what to report, what to block, and where records go."""

    def __init__(
        self,
        report: Optional[Iterable[str]] = None,
        block: Optional[Iterable[str]] = None,
        allow_commands: Sequence[str] = (),
        allow_hosts: Sequence[str] = ("localhost", "127.0.0.1", "::1"),
        sink: Optional[Callable[[Event], None]] = None,
        log: Optional[str] = None,
        include_libraries: bool = False,
        stack_depth: int = 8,
    ):
        block = set(block or ())
        if "all" in block:
            block = set(CATEGORIES)
        report = set(report) if report is not None else set(DEFAULT_CATEGORIES)
        if "all" in report:
            report = set(CATEGORIES)
        unknown = (report | block) - set(CATEGORIES)
        if unknown:
            raise ValueError(f"unknown categories: {sorted(unknown)}; known: {CATEGORIES}")
        self.report = report | block
        self.block = block
        self.allow_commands = [re.compile(p) for p in allow_commands]
        self.allow_hosts = list(allow_hosts)
        self.include_libraries = include_libraries
        self.stack_depth = stack_depth
        self.events: List[Event] = []
        self._sink = sink
        self._log = open(log, "a", buffering=1, encoding="utf-8") if log else None
        self._std = _std_dirs()
        self._libs = _lib_dirs()
        self._local = threading.local()
        self._lock = threading.Lock()

    # -- frames -----------------------------------------------------------
    def _is_std(self, path: str) -> bool:
        if path.startswith("<"):
            return True
        rp = os.path.realpath(path)
        return rp.startswith(self._std) and not rp.startswith(self._libs)

    def _is_lib(self, path: str) -> bool:
        return os.path.realpath(path).startswith(self._libs)

    def _is_own(self, path: str) -> bool:
        return os.path.realpath(path).startswith(_PKG_DIR)

    def _frames(self):
        f = sys._getframe(3)
        while f is not None and self._is_own(f.f_code.co_filename):
            f = f.f_back
        return f

    def _stack(self, f) -> List[str]:
        out = []
        while f is not None and len(out) < self.stack_depth:
            c = f.f_code
            out.append(f"{c.co_filename}:{f.f_lineno} in {c.co_name}")
            f = f.f_back
        return out

    def _site(self, f) -> str:
        first = None
        while f is not None:
            fn = f.f_code.co_filename
            if first is None:
                first = f
            if not self._is_std(fn) and (self.include_libraries or not self._is_lib(fn)):
                return f"{fn}:{f.f_lineno} in {f.f_code.co_name}"
            f = f.f_back
        if first is not None:
            return f"{first.f_code.co_filename}:{first.f_lineno} in {first.f_code.co_name}"
        return "?"

    # -- policy -----------------------------------------------------------
    def _host_allowed(self, host) -> bool:
        h = str(host).strip("[]").lower()
        return any(fnmatch.fnmatch(h, pat.lower()) for pat in self.allow_hosts)

    def _command_allowed(self, argv0) -> bool:
        a = os.path.basename(str(argv0))
        return any(p.search(a) or p.search(str(argv0)) for p in self.allow_commands)

    def _describe(self, name: str, args, caller) -> Optional[tuple]:
        """Return (detail, allowed) or None to ignore the event."""
        if name == "subprocess.Popen":
            exe, argv = args[0], args[1]
            if isinstance(argv, (list, tuple)):
                cmd = " ".join(_short(a, 200) for a in argv)
                argv0 = exe or (argv[0] if argv else "")
            else:
                cmd = _short(argv)
                argv0 = exe or (str(argv).split() or [""])[0]
            return cmd, self._command_allowed(argv0)
        if name == "os.system":
            cmd = _short(args[0])
            return cmd, self._command_allowed((cmd.split() or [""])[0])
        if name in ("os.exec", "os.posix_spawn", "os.spawn", "os.startfile"):
            path = args[1] if name == "os.spawn" else args[0]
            argv = args[2] if name == "os.spawn" else (args[1] if len(args) > 1 else ())
            cmd = " ".join(_short(a, 200) for a in argv) if isinstance(argv, (list, tuple)) else _short(path)
            return cmd or _short(path), self._command_allowed(path)
        if name == "compile":
            source, filename = args[0], args[1]
            if not isinstance(source, (str, bytes, bytearray)):
                return None
            if not str(filename).startswith("<") or str(filename).startswith("<frozen"):
                return None
            if caller is None:
                return None
            cf = caller.f_code.co_filename
            if self._is_std(cf) or (not self.include_libraries and self._is_lib(cf)):
                return None
            return _short(source), False
        if name == "pickle.find_class":
            return f"{args[0]}.{args[1]}", False
        if name in ("marshal.loads", "marshal.load"):
            if caller is None:
                return None
            cf = caller.f_code.co_filename
            if self._is_std(cf) or (not self.include_libraries and self._is_lib(cf)):
                return None
            return f"{len(args[0]) if args and hasattr(args[0], '__len__') else '?'} bytes", False
        if name == "socket.getaddrinfo":
            host, port = args[0], args[1]
            if host is None:
                return None
            if isinstance(host, bytes):
                host = host.decode("idna", "replace")
            self._local.last_host = str(host)
            return f"resolve {host}:{port}", self._host_allowed(host)
        if name == "socket.connect":
            addr = args[1]
            if isinstance(addr, tuple) and len(addr) >= 2:
                host = self._local.__dict__.pop("last_host", None)
                ip = addr[0]
                shown = f"{host} ({ip}):{addr[1]}" if host and host != ip else f"{ip}:{addr[1]}"
                return shown, self._host_allowed(ip) or (host is not None and self._host_allowed(host))
            return _short(addr), True  # unix sockets
        if name == "urllib.Request":
            return f"{args[3] or 'GET'} {_short(args[0])}", False
        if name == "open":
            path, mode = args[0], args[1]
            if not isinstance(mode, str) or not any(c in mode for c in "wax+"):
                return None
            return f"{path} ({mode})", False
        if name in ("os.remove", "os.chmod", "shutil.rmtree"):
            return _short(args[0]), False
        if name == "os.rename":
            return f"{args[0]} -> {args[1]}", False
        if name == "ctypes.dlopen":
            return _short(args[0]), False
        return None

    # -- the hook -----------------------------------------------------------
    def __call__(self, name: str, args) -> None:
        cat = _EVENT_CATEGORY.get(name)
        if cat is None or cat not in self.report:
            return
        if getattr(self._local, "busy", False):
            return
        self._local.busy = True
        try:
            caller = sys._getframe(1)
            while caller is not None and self._is_own(caller.f_code.co_filename):
                caller = caller.f_back
            d = self._describe(name, args, caller)
            if d is None:
                return
            detail, allowed = d
            if name == "socket.getaddrinfo" and cat not in self.block:
                return  # the connect record names the host
            blocked = cat in self.block and not allowed
            if name == "socket.connect" and allowed and cat in self.block:
                return
            ev = Event(
                category=cat, event=name, detail=detail,
                site=self._site(caller), stack=self._stack(caller),
                blocked=blocked, time=time.time(), pid=os.getpid(),
                thread=threading.current_thread().name,
            )
            self._emit(ev)
        finally:
            self._local.busy = False
        if blocked:
            raise GuardBlocked(ev)

    def _emit(self, ev: Event) -> None:
        with self._lock:
            self.events.append(ev)
            if len(self.events) > 10000:
                del self.events[:5000]
        if self._log is not None:
            self._log.write(ev.to_json() + "\n")
        if self._sink is not None:
            self._sink(ev)
        elif self._log is None:
            sys.stderr.write("[eyalsec-guard] " + ev.to_json() + "\n")


_active: Optional[Guard] = None
_hooked = False
_hook_lock = threading.Lock()


def _dispatch(name, args):
    g = _active
    if g is not None:
        g(name, args)


def install(guard: Optional[Guard] = None, **kwargs) -> Guard:
    """Install eyalsec-guard for this process and return the active Guard.

    Pass a :class:`Guard`, or the keyword arguments of ``Guard(...)``.
    Audit hooks cannot be removed, so one hook is added the first time and
    later calls replace the policy it applies.
    """
    global _active, _hooked
    g = guard if guard is not None else Guard(**kwargs)
    with _hook_lock:
        if not _hooked:
            sys.addaudithook(_dispatch)
            _hooked = True
        _active = g
    return g


def uninstall() -> None:
    """Stop reporting and blocking (the hook stays, doing nothing)."""
    global _active
    _active = None


def active() -> Optional[Guard]:
    """The Guard currently applied, or None."""
    return _active
