"""Defensive, local log scanner and SSH failure correlation (Linux, Python 3.10+)."""
import argparse
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import fnmatch
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

DEFAULT_RULES = [
    {"id": "LOG001", "contains": "failed login attempt", "severity": "medium"},
    {"id": "LOG002", "contains": "unauthorized access", "severity": "medium"},
    {"id": "LOG003", "contains": "malicious activity", "severity": "medium"},
]
DEFAULT_GLOBS = ["*.log", "secure", "messages", "syslog"]
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
SSH_FAILURE = re.compile(r"\bsshd(?:\[\d+\])?:\s+Failed (?:password|publickey) for (?:invalid user )?\S+ from ([\da-fA-F:.]+)(?=\s|$)", re.IGNORECASE)
ISO_TIMESTAMP = re.compile(r"^(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d))(?=\s|$)")
SEVERITIES = {"low", "medium", "high"}
MAX_LINE = 16 * 1024


def timestamp(line):
    match = ISO_TIMESTAMP.match(line)
    if match:
        try:
            return datetime.fromisoformat(match[1].replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            pass
    return None


def load_rules(path=None):
    if path is None:
        return DEFAULT_RULES
    with open(path, "rb") as handle:
        raw = handle.read(65537)
    if len(raw) > 65536:
        raise ValueError("rules file exceeds 64 KiB")
    rules = json.loads(raw)
    if not isinstance(rules, list) or len(rules) > 100:
        raise ValueError("rules must be a list of at most 100 objects")
    ids = {"SSH001", "SSH002"}
    for rule in rules:
        if (not isinstance(rule, dict) or set(rule) != {"id", "contains", "severity"}
                or not isinstance(rule["id"], str)
                or not re.fullmatch(r"[A-Z0-9_-]{1,40}", rule["id"])
                or rule["id"] in ids
                or not isinstance(rule["contains"], str)
                or not 1 <= len(rule["contains"].strip()) <= 256
                or not isinstance(rule["severity"], str)
                or rule["severity"] not in SEVERITIES):
            raise ValueError("invalid rule: use a unique id, literal contains and severity")
        ids.add(rule["id"])
    return rules


@dataclass
class Cursor:
    identity: tuple
    offset: int = 0
    dropping: bool = False


@dataclass
class Group:
    events: deque
    last_alert: datetime | None = None


class Detector:
    def __init__(self, rules, threshold=5, window=300, max_groups=4096):
        if not 2 <= threshold <= 100 or window <= 0 or max_groups <= 0:
            raise ValueError("invalid correlation settings")
        self.rules = [(r["id"], r["contains"].casefold(), r["severity"]) for r in rules]
        self.threshold = threshold
        self.window = timedelta(seconds=window)
        self.max_groups = max_groups
        self.groups = OrderedDict()

    @staticmethod
    def alert(rule, severity, source, offset, event_time, **fields):
        return {
            "schema": "python-log-detector/v1",
            "rule_id": rule,
            "severity": severity,
            "source": source,
            "offset_bytes": offset,
            "event_time": event_time.isoformat() if event_time else None,
            "observed_at": datetime.now(timezone.utc).isoformat(),
            **fields,
        }

    def reset_source(self, source):
        for key in list(self.groups):
            if key[0] == source:
                del self.groups[key]

    def inspect(self, line, source, offset, identity):
        # Only metadata is emitted, never raw messages, usernames or passwords.
        line = ANSI.sub("", line)
        event_time = timestamp(line)
        folded = line.casefold()
        for rule, needle, severity in self.rules:
            if needle in folded:
                yield self.alert(rule, severity, source, offset, event_time)
        ssh = SSH_FAILURE.search(line)
        if not ssh:
            return
        try:
            ip = str(ipaddress.ip_address(ssh[1]))
        except ValueError:
            return
        yield self.alert("SSH001", "medium", source, offset, event_time,
                         src_ip=ip)
        # Correlate only timestamped, chronological events from the same file.
        # A sliding window with a per-group cooldown prevents alert floods.
        if event_time is None:
            return
        key = (source, identity, ip)
        group = self.groups.pop(key, Group(deque(maxlen=self.threshold)))
        self.groups[key] = group
        events = group.events
        if len(self.groups) > self.max_groups:
            self.groups.popitem(last=False)
        if events and event_time < events[-1]:
            return
        while events and event_time - events[0] > self.window:
            events.popleft()
        events.append(event_time)
        if len(events) == self.threshold and (
                group.last_alert is None or event_time - group.last_alert > self.window):
            group.last_alert = event_time
            yield self.alert("SSH002", "high", source, offset, event_time,
                             src_ip=ip, mitre_technique="T1110",
                             count=self.threshold,
                             window_seconds=int(self.window.total_seconds()),
                             first_event_time=events[0].isoformat())


def warn(message, source):
    # JSON encoding also protects terminals from filenames with control chars.
    print(json.dumps({"warning": message, "source": str(source)}), file=sys.stderr)


def read_file(handle, size, cursor, detector, source, follow):
    """Read bounded lines; keep incomplete lines for the next polling pass."""
    while handle.tell() < size:
        start = handle.tell()
        chunk = handle.readline(min(MAX_LINE + 1, size - start))
        if not chunk:
            break
        complete = chunk.endswith(b"\n")
        if cursor.dropping or len(chunk) > MAX_LINE:
            if not cursor.dropping:
                warn("oversized line skipped", source)
            cursor.dropping = not complete
        elif not complete and follow:
            # A writer may still be appending. Re-read only this unfinished line.
            handle.seek(start)
            break
        elif b"\x00" in chunk:
            warn("binary content skipped", source)
        else:
            try:
                line = chunk.decode("utf-8")
            except UnicodeDecodeError:
                warn("invalid UTF-8 line skipped", source)
            else:
                yield from detector.inspect(line, source, start, cursor.identity)
        cursor.offset = handle.tell()


class Scanner:
    def __init__(self, root, detector, globs, max_file_bytes=64 * 1024 * 1024,
                 max_files=1000):
        # The operator chooses the root. Never follow symlinks inside it.
        root = Path(root)
        if root.is_symlink():
            raise ValueError("root must not be a symlink")
        self.root = root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("root must be a directory")
        self.detector = detector
        self.globs = globs
        self.max_file_bytes = max_file_bytes
        self.max_files = max_files
        self.cursors = {}

    def scan(self, follow=False):
        if not hasattr(os, "fwalk") or not hasattr(os, "O_NOFOLLOW"):
            raise RuntimeError("Linux/Unix with fwalk and O_NOFOLLOW required")
        seen = set()
        count = 0
        for root, dirs, files, directory_fd in os.fwalk(
                self.root, follow_symlinks=False,
                onerror=lambda exc: warn("directory read error", exc.filename)):
            dirs.sort()
            for name in sorted(files):
                if not any(fnmatch.fnmatchcase(name, g) for g in self.globs):
                    continue
                count += 1
                if count > self.max_files:
                    warn("file limit reached", self.root)
                    if follow:
                        self.cursors = {k: v for k, v in self.cursors.items() if k in seen}
                    return
                source = str((Path(root) / name).relative_to(self.root))
                seen.add(source)
                fd = None
                try:
                    # Check before opening and re-check the actual descriptor;
                    # O_NOFOLLOW rejects symlinks and O_NONBLOCK avoids FIFO hangs.
                    info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=directory_fd)
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    if info.st_size > self.max_file_bytes:
                        warn("file exceeds size limit", source)
                        continue
                    identity = (info.st_dev, info.st_ino)
                    cursor = self.cursors.get(source) if follow else None
                    if cursor is None or cursor.identity != identity or info.st_size < cursor.offset:
                        if follow:
                            self.detector.reset_source(source)
                        cursor = Cursor(identity)
                    if follow:
                        self.cursors[source] = cursor
                    with os.fdopen(fd, "rb") as handle:
                        fd = None
                        handle.seek(cursor.offset)
                        yield from read_file(handle, info.st_size, cursor,
                                             self.detector, source, follow)
                except OSError:
                    warn("file read error", source)
                finally:
                    if fd is not None:
                        os.close(fd)
        if follow:
            self.cursors = {k: v for k, v in self.cursors.items() if k in seen}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, help="authorized directory containing logs")
    parser.add_argument("--glob", action="append", help="filename glob; may be repeated")
    parser.add_argument("--rules", help="JSON file containing literal matching rules")
    parser.add_argument("--follow", action="store_true", help="poll for newly appended lines")
    parser.add_argument("--interval", type=float, default=2.0, help="polling interval in seconds")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=300, help="correlation window in seconds")
    parser.add_argument("--max-file-mib", type=int, default=64)
    parser.add_argument("--max-files", type=int, default=1000)
    args = parser.parse_args(argv)
    if not (0.1 <= args.interval <= 3600 and 1 <= args.max_file_mib <= 1024
            and 1 <= args.max_files <= 10000 and 2 <= args.threshold <= 100
            and 1 <= args.window <= 86400):
        parser.error("invalid limits: interval 0.1–3600, MiB 1–1024, files 1–10000, threshold 2–100, window 1–86400")
    try:
        detector = Detector(load_rules(args.rules), args.threshold, args.window)
        scanner = Scanner(args.root, detector, args.glob or DEFAULT_GLOBS,
                          args.max_file_mib * 1024 * 1024, args.max_files)
        while True:
            for alert in scanner.scan(follow=args.follow):
                print(json.dumps(alert, ensure_ascii=True), flush=True)
            if not args.follow:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        warn(type(exc).__name__ + ": " + str(exc), args.root)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
