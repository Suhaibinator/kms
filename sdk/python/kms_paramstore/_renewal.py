"""Route generated SDK calls across verified mTLS channel replacements."""

from __future__ import annotations

import asyncio
import threading
import weakref
from typing import Any, Callable

import grpc

from . import errors
from ._gen import kms_pb2, kms_pb2_grpc
from .tls import ReloadingMTLS


def channel_epoch(client: Any) -> int | None:
    """Distinguish a local renewal from normal stream disconnection."""
    channel = getattr(client, "_channel", None)
    return channel.epoch if isinstance(channel, _Router) else None


class _Generation:
    def __init__(self, channel: Any, digest: tuple[bytes, ...]) -> None:
        self.channel = channel
        self.digest = digest
        self.unaries = 0
        self.streams: weakref.WeakSet[Any] = weakref.WeakSet()


class _Router:
    """The SDK's generated stubs use unary_unary and stream_stream only.

    Pick the channel when the call starts, including calls made by release
    stubs constructed before renewal. In-flight unaries finish exactly once.
    Stream supervisors already know how to resume their own cursors.
    """

    def __init__(
        self,
        tls: ReloadingMTLS,
        endpoint: str,
        options: list[tuple[str, object]],
        timeout: float,
        log: Callable[..., None],
        *,
        connect: Callable[..., Any],
    ) -> None:
        self._tls = tls
        self._timeout = timeout
        self._log = log
        # Probe using a fresh handshake, never a pooled connection.
        options = [opt for opt in options if opt[0] != "grpc.use_local_subchannel_pool"]
        options.append(("grpc.use_local_subchannel_pool", 1))
        self._connect = lambda creds: connect(endpoint, creds, options=options)
        self._lock = threading.Lock()
        self._closed = threading.Event()
        self._live: set[_Generation] = set()
        try:
            digest, creds = tls._read()
        except OSError:
            raise errors.ConfigError("cannot read mTLS certificate, private key or CA bundle") from None
        self._current = _Generation(self._connect(creds), digest)
        self._live.add(self._current)
        self._identity: tuple[str, str, str] | None = None
        self._warned = False
        self.epoch = 0

    def _candidate(self, digest: tuple[bytes, ...], creds: grpc.ChannelCredentials) -> _Generation:
        with self._lock:
            self._assert_open()
            candidate = _Generation(self._connect(creds), digest)
            self._live.add(candidate)
            return candidate

    def _probe(self, generation: _Generation) -> Any:
        # Intentionally omit any caller token. The replacement must prove
        # possession of a working certificate for the original workload.
        return kms_pb2_grpc.AdminServiceStub(generation.channel).WhoAmI(
            kms_pb2.WhoAmIRequest(), timeout=self._timeout,
        )

    def _verify(self, response: Any) -> None:
        identity = (response.name, response.namespace.env, response.namespace.app)
        if (
            not response.name
            or response.kind != "client"
            or response.auth_method != "mtls"
            or (self._tls.expected_identity is not None and response.name != self._tls.expected_identity)
            or (self._identity is not None and self._identity != identity)
        ):
            raise errors.UnauthenticatedError("mTLS renewal identity mismatch")
        self._identity = identity

    def _assert_open(self) -> None:
        if self._closed.is_set():
            raise errors.FailedPreconditionError("KMS client is closed")
        if self._identity is None:
            raise errors.UnauthenticatedError("initial mTLS authentication failed")

    def _warn(self) -> None:
        if not self._closed.is_set() and not self._warned:
            self._warned = True
            self._log("mTLS renewal check failed; retaining current channel and retrying")

    def _publish(self, new: _Generation) -> None:
        with self._lock:
            self._assert_open()
            old, self._current = self._current, new
            self.epoch += 1
            streams = list(old.streams)
        # Publish before waking the supervisors, even while unary calls drain.
        for call in streams:
            call.cancel()

    def _acquire(self) -> _Generation:
        with self._lock:
            self._assert_open()
            self._current.unaries += 1
            return self._current

    def _release(self, generation: _Generation) -> bool:
        with self._lock:
            generation.unaries -= 1
            return self._retire_locked(generation)

    def _retire_locked(self, generation: _Generation) -> bool:
        if generation is self._current or generation.unaries or generation not in self._live:
            return False
        self._live.remove(generation)
        return True

    def _retire(self) -> list[_Generation]:
        with self._lock:
            return [g for g in list(self._live) if self._retire_locked(g)]

    def _shutdown(self) -> list[_Generation]:
        self._closed.set()
        with self._lock:
            remaining = list(self._live)
            self._live.clear()
            return remaining

    def stream_stream(self, *spec: Any, **opts: Any) -> Callable[..., Any]:
        def start(*args: Any, **kwargs: Any) -> Any:
            with self._lock:
                self._assert_open()
                current = self._current
                call = current.channel.stream_stream(*spec, **opts)(*args, **kwargs)
                current.streams.add(call)
                return call
        return start


class RotatingChannel(_Router):
    def __init__(self, *args: Any) -> None:
        super().__init__(*args, connect=grpc.secure_channel)
        try:
            self._verify(self._probe(self._current))
        except Exception:
            self._current.channel.close()
            raise errors.UnauthenticatedError("initial mTLS authentication failed") from None
        self._thread = threading.Thread(target=self._run, name="kms-mtls-renewal", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._closed.wait(self._tls.reload_interval):
            try:
                digest, creds = self._tls._read(self._current.digest)
                if creds is not None:
                    candidate = self._candidate(digest, creds)
                    self._verify(self._probe(candidate))
                    if self._tls._read(digest)[0] == digest:
                        self._publish(candidate)
                self._warned = False
            except Exception:
                self._warn()
            finally:
                for generation in self._retire():
                    generation.channel.close()

    def unary_unary(self, *spec: Any, **opts: Any) -> Callable[..., Any]:
        def invoke(*args: Any, **kwargs: Any) -> Any:
            generation = self._acquire()
            try:
                return generation.channel.unary_unary(*spec, **opts)(*args, **kwargs)
            finally:
                if self._release(generation):
                    generation.channel.close()
        return invoke

    def close(self) -> None:
        for generation in self._shutdown():
            generation.channel.close()
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=2.0)


class AsyncRotatingChannel(_Router):
    def __init__(self, *args: Any) -> None:
        loop = asyncio.get_running_loop()
        super().__init__(*args, connect=grpc.aio.secure_channel)
        self._ready = asyncio.Event()
        self._task = loop.create_task(self._run(), name="kms-async-mtls-renewal")

    async def ready(self) -> None:
        # Cancelling a waiting operation must not cancel the shared probe.
        await self._ready.wait()
        self._assert_open()

    async def _run(self) -> None:
        try:
            self._verify(await self._probe(self._current))
        except Exception:
            await self._current.channel.close()
            return
        finally:
            self._ready.set()
        while not self._closed.is_set():
            await asyncio.sleep(self._tls.reload_interval)
            try:
                digest, creds = await asyncio.to_thread(self._tls._read, self._current.digest)
                if creds is not None:
                    candidate = self._candidate(digest, creds)
                    self._verify(await self._probe(candidate))
                    if (await asyncio.to_thread(self._tls._read, digest))[0] == digest:
                        self._publish(candidate)
                self._warned = False
            except Exception:
                self._warn()
            finally:
                for generation in self._retire():
                    await generation.channel.close()

    def unary_unary(self, *spec: Any, **opts: Any) -> Callable[..., Any]:
        async def invoke(*args: Any, **kwargs: Any) -> Any:
            await self.ready()
            generation = self._acquire()
            try:
                return await generation.channel.unary_unary(*spec, **opts)(*args, **kwargs)
            finally:
                if self._release(generation):
                    await generation.channel.close()
        return invoke

    async def close(self) -> None:
        remaining = self._shutdown()
        self._ready.set()
        self._task.cancel()
        await asyncio.gather(self._task, return_exceptions=True)
        for generation in remaining:
            await generation.channel.close()
