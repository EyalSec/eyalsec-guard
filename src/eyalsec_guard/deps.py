"""Which installed distribution did what at runtime.

eyalsec-guard names the line of code behind every operation it records. This
module answers the next question: which installed package does that line
belong to? :class:`DistributionIndex` maps a source or library file to the
distribution that installed it, using the file lists that ``pip`` and other
installers record (``importlib.metadata``), and :class:`DependencyReport`
collects, per distribution, the commands it ran, the hosts it contacted, the
native libraries it loaded, the code it evaluated, the classes it unpickled
and the files it touched.
"""

from __future__ import annotations

import os
import sys
import threading
from typing import Dict, Iterable, List, Optional, Tuple

try:  # Python 3.9 ships importlib.metadata in the standard library too
    from importlib import metadata as _metadata
except ImportError:  # pragma: no cover
    _metadata = None

__all__ = ["DistributionIndex", "DependencyReport", "APPLICATION", "REPORT_KEYS"]

#: Name used in reports for code that belongs to no installed distribution.
APPLICATION = "your code"

#: Report section for each category, in the order they are printed.
REPORT_KEYS = (
    ("command", "commands", "commands run"),
    ("network", "hosts", "hosts contacted"),
    ("native", "native_libraries", "native libraries loaded"),
    ("code", "code_evaluated", "code evaluated"),
    ("deserialization", "classes_unpickled", "classes unpickled"),
    ("file", "files", "files touched"),
)

_CODE_SUFFIXES = (".py", ".so", ".pyd", ".dll", ".dylib")
_MAX_PER_SECTION = 1000


def _norm(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


class DistributionIndex:
    """Map a file path to the installed distribution that owns it."""

    def __init__(self, paths: Optional[Iterable[str]] = None):
        self._paths = list(paths) if paths is not None else None
        self._files: Dict[str, str] = {}
        self._tops: Dict[str, Optional[str]] = {}
        self._versions: Dict[str, str] = {}
        self._cache: Dict[str, Optional[str]] = {}
        self._built = False
        self._lock = threading.Lock()

    # -- building ---------------------------------------------------------
    def _distributions(self):
        if _metadata is None:  # pragma: no cover
            return []
        if self._paths is not None:
            return _metadata.distributions(path=self._paths)
        return _metadata.distributions()

    def _add_top(self, top: str, name: str) -> None:
        # a top-level directory shared by several distributions (a namespace
        # package) cannot name one of them, so it is marked ambiguous
        if top in self._tops and self._tops[top] != name:
            self._tops[top] = None
        else:
            self._tops[top] = name

    def build(self) -> "DistributionIndex":
        """Read every installed distribution's file list (done once, lazily)."""
        with self._lock:
            if self._built:
                return self
            for dist in self._distributions():
                try:
                    name = dist.metadata["Name"]
                    if not name:
                        continue
                    self._versions.setdefault(name, dist.version or "")
                    base = os.path.realpath(str(dist.locate_file("")))
                    files = dist.files
                    if files:
                        for f in files:
                            rel = str(f)
                            if not rel.endswith(_CODE_SUFFIXES):
                                continue
                            self._files.setdefault(_norm(os.path.join(base, rel)), name)
                            parts = rel.replace("\\", "/").split("/")
                            if parts[0] not in ("..", ".", ""):
                                top = parts[0] if len(parts) > 1 else parts[0].rsplit(".", 1)[0]
                                self._add_top(_norm(os.path.join(base, top)), name)
                    else:
                        text = dist.read_text("top_level.txt") or ""
                        for top in text.split():
                            self._add_top(_norm(os.path.join(base, top)), name)
                except Exception:
                    continue
            self._built = True
        return self

    # -- lookups ----------------------------------------------------------
    def lookup(self, filename: str) -> Optional[str]:
        """The distribution that installed ``filename``, or None."""
        try:
            return self._cache[filename]
        except KeyError:
            pass
        if not self._built:
            self.build()
        name = None
        if filename and not filename.startswith("<"):
            path = _norm(os.path.realpath(filename))
            name = self._files.get(path)
            if name is None:
                # a file the installer did not list (generated at runtime, or
                # a distribution with no file list): go by its top-level package
                parent = path
                while True:
                    up = os.path.dirname(parent)
                    if up == parent:
                        break
                    hit = self._tops.get(parent)
                    if hit is None and parent.endswith(".py"):
                        hit = self._tops.get(parent[:-3])
                    if hit:
                        name = hit
                        break
                    parent = up
        self._cache[filename] = name
        return name

    def version(self, name: str) -> str:
        if not self._built:
            self.build()
        return self._versions.get(name, "")


class DependencyReport:
    """Per distribution: what it did while the program ran."""

    def __init__(self, index: DistributionIndex, project: Optional[str] = None):
        self.index = index
        self.project = project
        self._data: Dict[str, Dict[str, Dict[str, int]]] = {}
        self._via: Dict[str, Dict[str, int]] = {}
        self._lock = threading.Lock()

    def add(self, category: str, distribution: str, target: str, via: Iterable[str] = ()) -> None:
        name = distribution or APPLICATION
        with self._lock:
            section = self._data.setdefault(name, {}).setdefault(category, {})
            if target in section or len(section) < _MAX_PER_SECTION:
                section[target] = section.get(target, 0) + 1
            callers = self._via.setdefault(name, {})
            for v in via:
                callers[v] = callers.get(v, 0) + 1

    def _entry(self, name: str) -> dict:
        cats = self._data.get(name, {})
        entry = {
            "name": name,
            "version": "" if name == APPLICATION else self.index.version(name),
            "operations": sum(sum(c.values()) for c in cats.values()),
        }
        for category, key, _ in REPORT_KEYS:
            entry[key] = sorted(cats.get(category, {}))
        entry["called_through"] = sorted(self._via.get(name, {}))
        return entry

    def as_dict(self) -> dict:
        """The report as plain data, ready for ``json.dumps``."""
        from . import __version__

        with self._lock:
            names = sorted(n for n in self._data if n != APPLICATION)
            deps = [self._entry(n) for n in names]
            app = self._entry(APPLICATION)
        return {
            "tool": "eyalsec-guard",
            "version": __version__,
            "python": "%d.%d.%d" % sys.version_info[:3],
            "project": self.project or "",
            "dependencies": deps,
            "application": app,
        }

    def format(self, limit: int = 20, width: int = 110) -> str:
        """The report as text, one block per distribution."""
        d = self.as_dict()
        lines = ["eyalsec-guard: what each dependency did at runtime"]
        blocks: List[Tuple[str, dict]] = [
            (f"{e['name']} {e['version']}".rstrip(), e) for e in d["dependencies"]
        ]
        if d["application"]["operations"]:
            blocks.append((APPLICATION, d["application"]))
        if not blocks:
            lines.append("  no operations recorded")
            return "\n".join(lines)
        for title, e in blocks:
            n = e["operations"]
            lines.append(f"  {title}  ({n} operation{'s' if n != 1 else ''})")
            for _, key, label in REPORT_KEYS:
                items = e[key]
                if not items:
                    continue
                lines.append(f"    {label}:")
                for item in items[:limit]:
                    one = " ".join(str(item).split())
                    lines.append("      " + (one if len(one) <= width else one[: width - 3] + "..."))
                if len(items) > limit:
                    lines.append(f"      ... and {len(items) - limit} more")
            if e["called_through"]:
                lines.append("    reached through: " + ", ".join(e["called_through"]))
        return "\n".join(lines)
