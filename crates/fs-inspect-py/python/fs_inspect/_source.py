"""``Source`` and ``AsyncSource``: the base classes of a caller's disk (``DiskSpec.source``)."""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod

from fs_inspect._errors import IoError
from fs_inspect._native import DEFAULT_QUEUE_DEPTH

__all__ = ["AsyncSource", "Source"]


class Source(ABC):
    """A disk's bytes, from the caller (``DiskSpec.source``, ``disk_id``): subclass it.

    ``size`` and ``read_into`` are required. ``read_into(offset, buf, context)`` fills all of
    ``buf`` with the bytes at ``offset`` and returns ``len(buf)``. ``context`` is the object a
    read of a file's bytes carries (its handle's, given to ``File.with_read_context``, or an
    export's, a verification's or a read-ahead's ``read_context``), the very object given, and
    ``None`` for every other read (opening a file, listing, metadata). Returning fewer is a
    short read, which fails as ``IoError``. ``read_into`` may be called from several threads at once, up
    to ``queue_depth``. ``buf`` is lent for the call only: a view of it kept after the call
    returns cannot be used.

    The class of the exception a read raises says what happened:

    - ``DataMissingError`` or ``FileNotFoundError``: the source does not have these bytes;
    - ``CorruptError``: what holds them is damaged;
    - ``UnsupportedError`` or ``NotImplementedError``: the source cannot give them;
    - ``PermissionDeniedError`` or ``PermissionError``: access is refused;
    - ``CancelledError``: the read was cancelled;
    - any other ``Exception``: the read failed (``IoError``);
    - a ``BaseException`` that is not an ``Exception`` (``KeyboardInterrupt``): the call is
      cancelled.

    Missing or damaged bytes leave out only what they belong to (a file, a volume). A call
    that fails because of the read raises the source's exception as it is.

    The other members are optional; the library uses them only when a subclass overrides
    them. ``data_ranges(offset, length)`` returns the ``(offset, length)`` ranges of the span
    that hold data, or ``None`` for all of it; the rest reads as zeros and is not read. What
    it raises fails the call, as for a read. ``read_batch(runs, context)`` fills, for each
    ``(offset, buf, parts)`` run (sorted by offset, apart), only the ``(start, length)`` parts
    of ``buf`` that the library needs: it is handed every run the library knows it needs at
    once (the merged reads of a file's data, of a batch of small files), so a source that
    fetches in large units plans them together. What it raises fails the batch, as for a read.
    Without it, each run is read whole with ``read_into``, up to ``queue_depth`` at once.
    ``sector_size`` and ``queue_depth`` are ``None`` (unknown, the default) or positive; 0 is
    refused.
    """

    @property
    @abstractmethod
    def size(self) -> int:
        """The disk's size in bytes."""

    @property
    def sector_size(self) -> int | None:
        """The disk's sector size in bytes, ``None`` when unknown."""
        return None

    @property
    def queue_depth(self) -> int | None:
        """How many reads may run at once, ``None`` for the default."""
        return None

    @abstractmethod
    def read_into(self, offset: int, buf: memoryview, context: object, /) -> int:
        """Fills all of ``buf`` with the bytes at ``offset``; returns ``len(buf)``."""

    def data_ranges(self, offset: int, length: int, /) -> list[tuple[int, int]] | None:
        """The ``(offset, length)`` ranges of the span that hold data, ``None`` for all."""
        return None

    def read_batch(self, runs: list[tuple[int, memoryview, list[tuple[int, int]]]], context: object, /) -> None:
        """Fills the ``(start, length)`` parts of each ``(offset, buf, parts)`` run's ``buf``
        (the bytes at ``offset + start``); the rest of each ``buf`` is not used. By default,
        each ``buf`` whole, one after the other."""
        for offset, buf, _ in runs:
            n = self.read_into(offset, buf, context)
            if n != len(buf):
                raise IoError(f"the source read {n} of the {len(buf)} bytes asked (a short read)")


class AsyncSource(ABC):
    """A ``Source`` whose methods are coroutines, read on an event loop through
    ``fs_inspect.aio.LoopSource``. Its members mean the same as ``Source``'s; its
    ``read_batch`` is always used, its default reading each run whole with ``read_into``."""

    @property
    @abstractmethod
    def size(self) -> int:
        """The disk's size in bytes."""

    @property
    def sector_size(self) -> int | None:
        """The disk's sector size in bytes, ``None`` when unknown."""
        return None

    @property
    def queue_depth(self) -> int | None:
        """How many reads may run at once, ``None`` for the default."""
        return None

    @abstractmethod
    async def read_into(self, offset: int, buf: memoryview, context: object, /) -> int:
        """Fills all of ``buf`` with the bytes at ``offset``; returns ``len(buf)``."""

    async def data_ranges(self, offset: int, length: int, /) -> list[tuple[int, int]] | None:
        """The ``(offset, length)`` ranges of the span that hold data, ``None`` for all."""
        return None

    async def read_batch(self, runs: list[tuple[int, memoryview, list[tuple[int, int]]]], context: object, /) -> None:
        """Fills the ``(start, length)`` parts of each ``(offset, buf, parts)`` run's ``buf``.
        By default, each ``buf`` whole with ``read_into``, at most ``queue_depth`` at once
        (``DEFAULT_QUEUE_DEPTH`` when it is ``None``)."""
        slots = asyncio.Semaphore(self.queue_depth or DEFAULT_QUEUE_DEPTH)

        async def whole(offset: int, buf: memoryview) -> None:
            async with slots:
                n = await self.read_into(offset, buf, context)
            if n != len(buf):
                raise IoError(f"the source read {n} of the {len(buf)} bytes asked (a short read)")

        await asyncio.gather(*(whole(offset, buf) for offset, buf, _ in runs))
