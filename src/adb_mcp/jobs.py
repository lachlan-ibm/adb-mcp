"""Background jobs so long operations (dumps, pulls, flashing) survive client tool-call timeouts.

Work functions don't take a job argument: they call `report()` and `check_cancelled()`, which act on
the job bound to the current thread (if any). That keeps the same code usable synchronously.
"""

from __future__ import annotations

import subprocess
import threading
import time
import uuid
from collections.abc import Callable
from typing import Any

from .errors import AdbError


class Cancelled(Exception):
    """Raised inside a job's thread once the job has been cancelled."""


_local = threading.local()


class Job:
    def __init__(self, name: str, description: str):
        self.id = uuid.uuid4().hex[:8]
        self.name = name
        self.description = description
        self.status = "running"
        self.progress: float | None = None
        self.message = ""
        self.result: Any = None
        self.error: str | None = None
        self.started = time.time()
        self.finished: float | None = None
        self._cancel = threading.Event()
        self._done = threading.Event()
        self._procs: set[subprocess.Popen] = set()
        self._lock = threading.Lock()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def update(self, message: str | None = None, progress: float | None = None) -> None:
        if message is not None:
            self.message = message
        if progress is not None:
            self.progress = max(0.0, min(1.0, progress))

    def check(self) -> None:
        if self._cancel.is_set():
            raise Cancelled()

    def wait(self, timeout: float | None) -> bool:
        return self._done.wait(timeout)

    def cancel(self) -> None:
        self._cancel.set()
        with self._lock:
            procs = list(self._procs)
        for proc in procs:
            try:
                proc.kill()
            except OSError:
                pass

    def add_process(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._procs.add(proc)
        if self._cancel.is_set():
            proc.kill()

    def remove_process(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._procs.discard(proc)

    def summary(self, include_result: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "job_id": self.id,
            "name": self.name,
            "description": self.description,
            "status": self.status,
            "elapsed_s": round((self.finished or time.time()) - self.started, 1),
        }
        if self.progress is not None:
            out["progress_pct"] = round(self.progress * 100, 1)
        if self.message:
            out["message"] = self.message
        if self.error:
            out["error"] = self.error
        if include_result and self.status == "done":
            out["result"] = self.result
        return out


class JobManager:
    def __init__(self, keep: int = 50):
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()
        self._keep = keep

    def start(self, name: str, description: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Job:
        job = Job(name, description)

        def runner() -> None:
            _local.job = job
            try:
                job.result = fn(*args, **kwargs)
                job.status = "done"
                if job.progress is not None:
                    job.progress = 1.0
            except Cancelled:
                job.status = "cancelled"
            except Exception as exc:  # noqa: BLE001 - reported through the job record
                job.status = "cancelled" if job.cancelled else "error"
                job.error = str(exc) if isinstance(exc, AdbError) else f"{type(exc).__name__}: {exc}"
            finally:
                job.finished = time.time()
                _local.job = None
                job._done.set()

        with self._lock:
            self._jobs[job.id] = job
            finished = [j for j in self._jobs.values() if j.status != "running"]
            for old in finished[: max(0, len(self._jobs) - self._keep)]:
                self._jobs.pop(old.id, None)
        threading.Thread(target=runner, name=f"adb-mcp-job-{job.id}", daemon=True).start()
        return job

    def get(self, job_id: str) -> Job:
        job = self._jobs.get(job_id)
        if job is None:
            raise AdbError(f"Unknown job_id {job_id!r}. Known jobs: {', '.join(self._jobs) or 'none'}")
        return job

    def list(self) -> list[Job]:
        return sorted(self._jobs.values(), key=lambda j: j.started, reverse=True)


def current() -> Job | None:
    return getattr(_local, "job", None)


def report(message: str | None = None, progress: float | None = None) -> None:
    job = current()
    if job is not None:
        job.update(message, progress)


def check_cancelled() -> None:
    job = current()
    if job is not None:
        job.check()


def register_process(proc: subprocess.Popen) -> None:
    job = current()
    if job is not None:
        job.add_process(proc)


def unregister_process(proc: subprocess.Popen) -> None:
    job = current()
    if job is not None:
        job.remove_process(proc)
