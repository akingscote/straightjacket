"""Shared bounded subprocess I/O for fixed, reviewed local operations."""

import asyncio
import logging
import os
import re
import signal
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass

MAX_RECORD = 65_536
LOGGER = logging.getLogger(__name__)


class OperationError(Exception):
    def __init__(self, detail: str, status: int = 502) -> None:
        super().__init__(detail)
        self.detail, self.status = detail, status


def diagnostic(value: bytes) -> str:
    text = value.decode("utf-8", errors="replace")
    if "PRIVATE KEY-----" in text or "client-key-data:" in text:
        return "The tool returned sensitive diagnostic output, which was withheld."
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    text = re.sub(r"(?i)(bearer\s+|(?:token|password|secret)=)[^\s]+", r"\1[redacted]", text)
    return text[-1500:].strip()


@dataclass
class Running:
    process: asyncio.subprocess.Process
    errors: bytearray
    stderr_done: asyncio.Task[None]


class Processes:
    def __init__(self, limit: int = 16) -> None:
        self.limit = limit
        self.active: set[asyncio.subprocess.Process] = set()
        self._slots = asyncio.Semaphore(limit)

    @staticmethod
    async def stop(process: asyncio.subprocess.Process) -> None:
        if process.returncode is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(process.wait(), 3)
        except TimeoutError:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await process.wait()

    @asynccontextmanager
    async def spawn(
        self,
        argv: list[str],
        env: dict[str, str] | None = None,
        on_stderr: Callable[[bytes], None] | None = None,
    ) -> AsyncIterator[Running]:
        try:
            await asyncio.wait_for(self._slots.acquire(), 2)
        except TimeoutError as error:
            raise OperationError(
                "Live process limit reached. Stop another stream or job.", 429
            ) from error
        process: asyncio.subprocess.Process | None = None
        errors = bytearray()
        drain: asyncio.Task[None] | None = None

        async def drain_errors() -> None:
            assert process is not None and process.stderr is not None
            while chunk := await process.stderr.read(8192):
                errors.extend(chunk)
                del errors[:-16_384]
                if on_stderr:
                    on_stderr(chunk)

        try:
            environment = dict(os.environ if env is None else env)
            for key in list(environment):
                if key.startswith(("PULUMI_", "STRAIGHTJACKET_LIVE_")):
                    del environment[key]
            try:
                process = await asyncio.create_subprocess_exec(
                    *argv,
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=environment,
                    start_new_session=True,
                )
            except OSError as error:
                raise OperationError(
                    "Could not start the managed tool. Check its installation.", 503
                ) from error
            self.active.add(process)
            drain = asyncio.create_task(drain_errors())
            yield Running(process, errors, drain)
        finally:
            # A second cancellation must not interrupt reaping or leak a process slot.
            async def cleanup() -> None:
                try:
                    if process is not None:
                        try:
                            await self.stop(process)
                        finally:
                            self.active.discard(process)
                    if drain is not None:
                        try:
                            await asyncio.wait_for(drain, 2)
                        except TimeoutError:
                            LOGGER.warning("Closed an inherited stderr pipe after process exit")
                finally:
                    self._slots.release()

            cleanup_task = asyncio.create_task(cleanup())
            cancelled = False
            while not cleanup_task.done():
                try:
                    await asyncio.shield(cleanup_task)
                except asyncio.CancelledError:
                    cancelled = True
            cleanup_task.result()
            if cancelled:
                raise asyncio.CancelledError

    async def capture(
        self,
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float = 30,
        limit: int = 2_097_152,
    ) -> bytes:
        async with self.spawn(argv, env) as running:
            assert running.process.stdout is not None
            output = bytearray()
            try:
                async with asyncio.timeout(timeout):
                    while chunk := await running.process.stdout.read(16_384):
                        await asyncio.sleep(0)
                        if len(output) + len(chunk) > limit:
                            raise OperationError(
                                "Tool response exceeded its byte limit. Narrow the selection.", 413
                            )
                        output.extend(chunk)
                    code = await running.process.wait()
                    await running.stderr_done
            except TimeoutError as error:
                raise OperationError(
                    "The operation timed out. Check connectivity or finish login in your terminal.",
                    504,
                ) from error
            if code:
                raise OperationError(
                    diagnostic(running.errors) or f"The tool exited with code {code}."
                )
            return bytes(output)

    async def lines(
        self,
        argv: list[str],
        *,
        env: dict[str, str] | None = None,
        timeout: float = 1800,
        on_stderr: Callable[[bytes], None] | None = None,
        record_limit: int = MAX_RECORD,
    ) -> AsyncIterator[bytes | None]:
        if not MAX_RECORD <= record_limit <= 524_288:
            raise ValueError("Invalid reviewed stream record limit.")
        async with self.spawn(argv, env, on_stderr) as running:
            assert running.process.stdout is not None
            pending = bytearray()
            discarding = False
            try:
                async with asyncio.timeout(timeout):
                    while chunk := await running.process.stdout.read(8192):
                        # Keep a busy feed from monopolizing the API event loop.
                        await asyncio.sleep(0)
                        pieces = chunk.split(b"\n")
                        for index, piece in enumerate(pieces):
                            if not discarding:
                                if len(pending) + len(piece) > record_limit:
                                    pending.clear()
                                    discarding = True
                                    yield None
                                else:
                                    pending.extend(piece)
                            if index == len(pieces) - 1:
                                continue
                            if pending and not discarding:
                                yield bytes(pending)
                            pending.clear()
                            discarding = False
                    if pending and not discarding:
                        yield bytes(pending)
                    code = await running.process.wait()
                    await running.stderr_done
            except TimeoutError as error:
                raise OperationError(
                    "Stream reached its time limit. Start it again to continue.", 408
                ) from error
            if code:
                raise OperationError(
                    diagnostic(running.errors) or f"The stream tool exited with code {code}."
                )

    async def close(self) -> None:
        await asyncio.gather(*(self.stop(process) for process in tuple(self.active)))
