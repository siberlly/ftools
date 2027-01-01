"""Cross-process job ownership locks for background artifact indexing.

Locks are advisory ``flock`` locks on files under ``var/locks/<namespace>/``.
The OS releases an ``flock`` when the owning process crashes, so a new process
can safely recover a job whose lock is free while leaving jobs owned by a live
Web or MCP process untouched.
"""
from __future__ import annotations

import fcntl
import hashlib
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


class JobLocks:
    def __init__(self, var_dir: Path | str, namespace: str) -> None:
        self.directory = Path(var_dir) / "locks" / namespace
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass

    def lock_path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.directory / f"{digest}.lock"

    def try_acquire(self, key: str) -> int | None:
        """Return an owned file descriptor, or None when another owner holds it."""
        path = self.lock_path(key)
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.chmod(path, 0o600)
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(descriptor)
            return None
        except OSError:
            os.close(descriptor)
            raise
        return descriptor

    @staticmethod
    def release(descriptor: int | None) -> None:
        if descriptor is None:
            return
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    @contextmanager
    def hold(self, key: str) -> Iterator[bool]:
        """Test/helper context: yields False if another owner holds the lock."""
        descriptor = self.try_acquire(key)
        try:
            yield descriptor is not None
        finally:
            self.release(descriptor)

def recover_inactive_jobs(keys, locks: JobLocks, mark, message: str) -> int:
    """Mark only jobs whose lock can be acquired (i.e. no live process owns them)."""
    recovered = 0
    for key in keys:
        descriptor = locks.try_acquire(str(key))
        if descriptor is None:
            continue
        try:
            if mark(str(key), message):
                recovered += 1
        finally:
            locks.release(descriptor)
    return recovered


@contextmanager
def database_schema_lock(database):
    """Serialize first WAL conversion/schema migration across startup processes."""
    path=Path(database)
    path.parent.mkdir(parents=True,exist_ok=True)
    descriptor=os.open(str(path)+'.schema.lock',os.O_CREAT|os.O_RDWR,0o600)
    try:
        fcntl.flock(descriptor,fcntl.LOCK_EX)
        yield
    finally:JobLocks.release(descriptor)
