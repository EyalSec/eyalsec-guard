"""eyalsec-guard: see and stop risky operations in a running Python program.

eyalsec-guard installs one PEP 578 audit hook (``sys.addaudithook``) and turns
the interpreter's audit events into readable records: which shell command ran,
which string was evaluated as code, which class a pickle loaded, which host the
program connected to, and the line of your code that did it. In block mode it
stops the operation by raising :class:`GuardBlocked` at that line.

    import eyalsec_guard
    eyalsec_guard.install(block={"command", "code"}, allow_commands=[r"^git$"])

With ``dependencies=True`` every record also names the installed distribution
whose code made the call, and ``Guard.dependency_report()`` lists, per
dependency, the commands it ran, the hosts it contacted, the native libraries
it loaded and the code it evaluated.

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
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .deps import APPLICATION, DependencyReport, DistributionIndex

__all__ = [
    "CATEGORIES", "DEFAULT_CATEGORIES", "Event", "Guard", "GuardBlocked",
    "install", "uninstall", "active", "__version__",
    "DistributionIndex", "DependencyReport", "APPLICATION",
]
__version__ = "0.2.1"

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
    "import": "native",
}

_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC
_NATIVE_SUFFIXES = (".so", ".pyd", ".dll", ".dylib")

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
    #: the installed distribution whose code made the call ("" for your own
    #: code); filled when the guard runs with ``dependencies=True``
    distribution: str = ""
    #: the distributions the call came through, nearest first
    via: List[str] = field(default_factory=list)
    #: the bare subject of the operation: the command, host:port, class,
    #: path or library, without decoration
    target: str = ""
    time: float = 0.0
    pid: int = 0
    thread: str = ""

    def to_json(self) -> str:
        return json.dumps(asdict(self), default=str)


def _url_host(url) -> str:
    """host:port of a URL, with the scheme's default port filled in."""
    try:
        from urllib.parse import urlsplit

        u = urlsplit(str(url))
        port = u.port or {"http": 80, "https": 443, "ftp": 21}.get(u.scheme)
        return f"{u.hostname}:{port}" if port else (u.hostname or str(url))
    except Exception:
        return str(url)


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
        dependencies: bool = False,
        project: Optional[str] = None,
    ):
        block = set(block or ())
        if "all" in block:
            block = set(CATEGORIES)
        if report is not None:
            report = set(report)
        else:
            report = set(CATEGORIES) if dependencies else set(DEFAULT_CATEGORIES)
        if "all" in report:
            report = set(CATEGORIES)
        unknown = (report | block) - set(CATEGORIES)
        if unknown:
            raise ValueError(f"unknown categories: {sorted(unknown)}; known: {CATEGORIES}")
        self.report = report | block
        self.block = block
        self.allow_commands = [re.compile(p) for p in allow_commands]
        self.allow_hosts = list(allow_hosts)
        # a dependency report is about what installed packages do, so their own
        # eval/exec and marshal calls belong in it
        self.include_libraries = include_libraries or dependencies
        self.stack_depth = stack_depth
        self.dependencies = dependencies
        if project is None and dependencies:
            project = os.getcwd()
        self.project = os.path.realpath(project) if project else None
        self.events: List[Event] = []
        #: how many events were recorded in all (``events`` keeps the newest)
        self.total = 0
        self._sink = sink
        self._log = open(log, "a", buffering=1, encoding="utf-8") if log else None
        self._std = _std_dirs()
        self._libs = _lib_dirs()
        self._kind: dict = {}
        # read the installed file lists now, not from inside the audit hook
        self._index = DistributionIndex().build() if dependencies else None
        self._deps = DependencyReport(self._index, self.project) if dependencies else None
        inside = set(self._std) | set(self._libs)
        if self.project:
            inside.add(self.project.rstrip(os.sep) + os.sep)
        if sys.prefix != getattr(sys, "base_prefix", sys.prefix):
            inside.add(os.path.realpath(sys.prefix) + os.sep)
        self._inside = tuple(inside)
        self._local = threading.local()
        self._lock = threading.Lock()

    # -- frames -----------------------------------------------------------
    def _classify(self, path: str) -> str:
        """own (eyalsec-guard), std (standard library), lib (installed) or app."""
        try:
            return self._kind[path]
        except KeyError:
            pass
        if path.startswith("<"):
            kind = "std"
        else:
            rp = os.path.realpath(path)
            if rp.startswith(_PKG_DIR):
                kind = "own"
            elif rp.startswith(self._libs):
                kind = "lib"
            elif rp.startswith(self._std):
                kind = "std"
            else:
                kind = "app"
        if len(self._kind) < 50000:
            self._kind[path] = kind
        return kind

    def _is_std(self, path: str) -> bool:
        return self._classify(path) == "std"

    def _is_lib(self, path: str) -> bool:
        return self._classify(path) in ("lib", "own")

    def _is_own(self, path: str) -> bool:
        return self._classify(path) == "own"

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

    def _attribute(self, f, owner: Optional[str] = None) -> Tuple[str, List[str]]:
        """Name the distribution whose code made the call.

        It is the innermost frame that is neither the standard library nor
        eyalsec-guard: an installed distribution's file, or your own code
        (""). ``via`` lists the other distributions between it and your code.
        """
        dist = owner
        via: List[str] = []
        while f is not None:
            fn = f.f_code.co_filename
            if not self._is_std(fn) and not self._is_own(fn):
                d = self._index.lookup(fn)
                if dist is None:
                    if d is None:
                        return "", via
                    dist = d
                elif d is None:
                    break
                elif d != dist and d not in via:
                    via.append(d)
            f = f.f_back
        return dist or "", via

    def dependency_report(self) -> dict:
        """What each installed distribution did so far, as plain data.

        Needs ``dependencies=True``. Keys: ``dependencies`` (one entry per
        distribution with ``commands``, ``hosts``, ``native_libraries``,
        ``code_evaluated``, ``classes_unpickled`` and ``files``) and
        ``application`` (the same for code that belongs to no distribution).
        """
        if self._deps is None:
            raise RuntimeError("create the Guard with dependencies=True to get a dependency report")
        return self._deps.as_dict()

    def format_dependency_report(self, limit: int = 20) -> str:
        """The dependency report as text."""
        if self._deps is None:
            raise RuntimeError("create the Guard with dependencies=True to get a dependency report")
        return self._deps.format(limit=limit)

    # -- policy -----------------------------------------------------------
    def _host_allowed(self, host) -> bool:
        h = str(host).strip("[]").lower()
        return any(fnmatch.fnmatch(h, pat.lower()) for pat in self.allow_hosts)

    def _command_allowed(self, argv0) -> bool:
        a = os.path.basename(str(argv0))
        return any(p.search(a) or p.search(str(argv0)) for p in self.allow_commands)

    def _describe(self, name: str, args, caller) -> Optional[tuple]:
        """Return (detail, allowed[, target]) or None to ignore the event."""
        if name == "subprocess.Popen":
            exe, argv = args[0], args[1]
            if isinstance(argv, (list, tuple)):
                cmd = " ".join(_short(a, 200) for a in argv)
                argv0 = exe or (argv[0] if argv else "")
            else:
                cmd = _short(argv)
                argv0 = exe or (str(argv).split() or [""])[0]
            self._local.last_popen = (cmd, time.monotonic())
            return cmd, self._command_allowed(argv0)
        if name == "os.system":
            cmd = _short(args[0])
            return cmd, self._command_allowed((cmd.split() or [""])[0])
        if name in ("os.exec", "os.posix_spawn", "os.spawn", "os.startfile"):
            path = args[1] if name == "os.spawn" else args[0]
            argv = args[2] if name == "os.spawn" else (args[1] if len(args) > 1 else ())
            cmd = " ".join(_short(a, 200) for a in argv) if isinstance(argv, (list, tuple)) else _short(path)
            # subprocess starts some commands through os.posix_spawn, which
            # raises its own event for the command already recorded
            last = self._local.__dict__.pop("last_popen", None)
            if last is not None and last[0] == cmd and time.monotonic() - last[1] < 1:
                return None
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
            self._local.resolved = (str(host), str(port), time.monotonic())
            target = f"{host}:{port}" if port is not None else str(host)
            return f"resolve {host}:{port}", self._host_allowed(host), target
        if name == "socket.connect":
            addr = args[1]
            if isinstance(addr, tuple) and len(addr) >= 2:
                host = self._local.__dict__.pop("last_host", None)
                ip = addr[0]
                # A name often resolves to several addresses (localhost to ::1
                # and 127.0.0.1) and the client tries them in turn: the later
                # attempts are the same host. The name is only shown for them;
                # the allow decision stays with the address.
                name_ = host
                if name_ is None:
                    r = getattr(self._local, "resolved", None)
                    if r and r[1] == str(addr[1]) and time.monotonic() - r[2] < 5:
                        name_ = r[0]
                shown = f"{name_} ({ip}):{addr[1]}" if name_ and name_ != ip else f"{ip}:{addr[1]}"
                allowed = self._host_allowed(ip) or (host is not None and self._host_allowed(host))
                return shown, allowed, f"{name_ or ip}:{addr[1]}"
            return _short(addr), True  # unix sockets
        if name == "urllib.Request":
            return f"{args[3] or 'GET'} {_short(args[0])}", False, _url_host(args[0])
        if name == "open":
            path, mode = args[0], args[1]
            flags = args[2] if len(args) > 2 else None
            if isinstance(mode, str):
                writes = any(c in mode for c in "wax+")
                self._local.last_open = path
            elif isinstance(flags, int):
                # os.open gives flags instead of a mode string. open() with an
                # opener (pathlib does this) reaches os.open for the same path
                # right after its own event: one record is enough.
                if self._local.__dict__.pop("last_open", None) == path:
                    return None
                writes = bool(flags & _WRITE_FLAGS)
                mode = "w" if writes else "r"
            else:
                return None
            if writes:
                return f"{path} ({mode})", False
            if self.project is None or not isinstance(path, (str, bytes, os.PathLike)):
                return None
            # with a project directory set, reading a file outside it (and
            # outside Python's own directories) is worth a record too
            full = os.path.abspath(os.fsdecode(path))
            if (full + os.sep).startswith(self._inside):
                return None
            return f"{full} ({mode})", False
        if name in ("os.remove", "os.chmod", "shutil.rmtree"):
            return _short(args[0]), False
        if name == "os.rename":
            return f"{args[0]} -> {args[1]}", False
        if name == "ctypes.dlopen":
            if args[0] is None:
                return None  # the process itself (ctypes.pythonapi)
            return _short(args[0]), False
        if name == "import":
            # an extension module being loaded from an installed package or
            # from your project; the standard library's own are left out
            filename = args[1] if len(args) > 1 else None
            if not isinstance(filename, str) or not filename.endswith(_NATIVE_SUFFIXES):
                return None
            if self._is_std(filename):
                return None
            # in reports, name the library by its path inside site-packages
            real = os.path.realpath(filename)
            for lib in self._libs:
                if real.startswith(lib):
                    return filename, False, real[len(lib):]
            return filename, False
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
            detail, allowed = d[0], d[1]
            target = d[2] if len(d) > 2 else detail
            if name == "socket.getaddrinfo" and cat not in self.block:
                return  # the connect record names the host
            blocked = cat in self.block and not allowed
            if name == "socket.connect" and allowed and cat in self.block:
                return
            dist, via = "", []
            if self._index is not None:
                owner = self._index.lookup(detail) if name == "import" else None
                dist, via = self._attribute(caller, owner)
            ev = Event(
                category=cat, event=name, detail=detail,
                site=self._site(caller), stack=self._stack(caller),
                blocked=blocked, distribution=dist, via=via, target=target,
                time=time.time(), pid=os.getpid(),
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
            self.total += 1
            if len(self.events) > 10000:
                del self.events[:5000]
        if self._deps is not None:
            self._deps.add(ev.category, ev.distribution, ev.target, ev.via)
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
