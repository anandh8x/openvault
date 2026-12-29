from __future__ import annotations

import fcntl
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


class LocalStore:
    """Immutable content-addressed files on local filesystem / NFS / mount."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()

    def _path(self, key: str) -> Path:
        p = (self.root / key).resolve()
        if p != self.root and self.root not in p.parents:
            raise ValueError(f"key escapes store root: {key!r}")
        return p

    def get(self, key: str) -> bytes | None:
        p = self._path(key)
        try:
            return p.read_bytes()
        except FileNotFoundError:
            return None

    def head(self, key: str) -> tuple[int, float] | None:
        """Returns (size, mtime_unix) if present."""
        try:
            st = self._path(key).stat()
            return st.st_size, st.st_mtime
        except FileNotFoundError:
            return None

    def put_if_absent(self, key: str, data: bytes) -> bool:
        """Atomically creates immutable file if absent. Returns True if written, False if already existed."""
        dst = self._path(key)
        dst.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=str(dst.parent))
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.link(tmp, dst)
                created = True
            except FileExistsError:
                created = False
            if created:
                try:
                    dir_fd = os.open(str(dst.parent), os.O_RDONLY)
                    try:
                        os.fsync(dir_fd)
                    finally:
                        os.close(dir_fd)
                except OSError:
                    pass
            return created
        finally:
            try:
                os.unlink(tmp)
            except FileNotFoundError:
                pass

    def list_keys(self, prefix: str) -> list[str]:
        base = self.root / prefix
        if not base.exists():
            return []
        out: list[str] = []
        for p in sorted(base.rglob("*")):
            if p.is_file() and not p.name.startswith(".tmp-"):
                out.append(p.relative_to(self.root).as_posix())
        return sorted(out)

    def delete(self, key: str) -> bool:
        p = self._path(key)
        try:
            p.unlink()
            return True
        except FileNotFoundError:
            return False

    @contextmanager
    def lock(self, exclusive: bool = True, blocking: bool = True) -> Iterator[bool]:
        lock_dir = self.root / "locks"
        lock_dir.mkdir(parents=True, exist_ok=True)
        anchor = lock_dir / "repo.lock"
        fd = os.open(str(anchor), os.O_CREAT | os.O_RDWR, 0o600)
        mode = (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | (0 if blocking else fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, mode)
        except BlockingIOError:
            os.close(fd)
            raise TimeoutError("repository lock is held by another operation") from None
        try:
            yield True
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
