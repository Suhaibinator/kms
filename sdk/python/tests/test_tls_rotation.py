"""Exercise certificate renewal through real TLS channels and generated RPC stubs."""

from __future__ import annotations

import asyncio
import queue
import threading
from concurrent import futures
from itertools import chain

import grpc
import pytest

from kms_paramstore import (
    AsyncClient,
    AsyncReleaseLoader,
    AsyncReleaseLoaderConfig,
    Client,
    ReleaseLoader,
    ReleaseLoaderConfig,
    UnauthenticatedError,
    mtls_from_files,
)
from kms_paramstore._gen import kms_pb2, kms_pb2_grpc
from tests._fake_server import AdminServicer, FakeStore, ParameterServicer, WatchServicer
from tests._tls_support import create_test_tls_material, issue_workload_pair
from tests.conftest import NS
from tests.helpers import wait_until


class _WorkloadService(
    AdminServicer, ParameterServicer, WatchServicer,
    kms_pb2_grpc.ConfigurationReleaseServiceServicer,
):
    def __init__(self, serials):
        super().__init__(FakeStore(whoami_namespace=NS, whoami_auth_method="mtls"))
        self.store.put_param("/prod/app/key", value="before")
        self.serials = serials
        self.subscriptions = queue.Queue()
        self.sessions = queue.Queue()
        self.probe_started = threading.Event()
        self.allow_probe = threading.Event()
        self.allow_probe.set()
        self.wrong_identity = threading.Event()
        self.reads = []
        self.writes = []
        self.finish_write = threading.Event()

    def _serial(self, context):
        # Observe the verified leaf at the server, independent of SDK state.
        return self.serials[context.auth_context()["x509_pem_cert"][0].strip()]

    def WhoAmI(self, request, context):
        self.probe_started.set()
        if not self.allow_probe.wait(timeout=10):
            context.abort(grpc.StatusCode.DEADLINE_EXCEEDED, "probe not released")
        response = super().WhoAmI(request, context)
        if self._serial(context) == 3:
            response.name = "another-client"
            self.wrong_identity.set()
        return response

    def GetParameter(self, request, context):
        self.reads.append(request.ref.key)
        response = super().GetParameter(request, context)
        response.parameter.value = str(self._serial(context))
        return response

    def PutParameter(self, request, context):
        self.writes.append(self._serial(context))
        # Commit and broadcast first, then hold the unary reply across renewal.
        result = super().PutParameter(request, context)
        if not self.finish_write.wait(timeout=15):
            context.abort(grpc.StatusCode.DEADLINE_EXCEEDED, "write not released")
        return result

    def Subscribe(self, request_iterator, context):
        registration = next(request_iterator)
        self.subscriptions.put((self._serial(context), registration.last_seen_revision))
        yield from super().Subscribe(chain([registration], request_iterator), context)

    def RegisterReleaseSession(self, request, context):
        return kms_pb2.ReleaseSessionResponse(pin_capable=True)

    def GetInstanceRelease(self, request, context):
        # An inactive track still needs a live watch for its first activation.
        return kms_pb2.InstanceReleaseTarget()

    def WatchRelease(self, request_iterator, context):
        registration = next(request_iterator).register
        self.sessions.put((self._serial(context), registration.session_id))
        yield kms_pb2.WatchReleaseEvent(heartbeat=kms_pb2.Heartbeat(), revision=7)
        for _ in request_iterator:
            pass


@pytest.fixture
def workload(tmp_path):
    material = create_test_tls_material(tmp_path)
    serials = {}
    for serial in (1, 2, 3):
        generation = tmp_path / str(serial)
        issue_workload_pair(material, generation, serial)
        serials[(generation / "tls.crt").read_bytes().strip()] = serial
    mixed = tmp_path / "mixed"
    mixed.mkdir()
    (mixed / "tls.crt").symlink_to("../2/tls.crt")
    (mixed / "tls.key").symlink_to("../1/tls.key")

    def publish(serial):
        link = tmp_path / "..next"
        link.symlink_to(str(serial), target_is_directory=True)
        link.replace(tmp_path / "..data")

    publish(1)
    for name in ("tls.crt", "tls.key"):
        (tmp_path / name).symlink_to(f"..data/{name}")

    service = _WorkloadService(serials)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    kms_pb2_grpc.add_AdminServiceServicer_to_server(service, server)
    kms_pb2_grpc.add_ParameterServiceServicer_to_server(service, server)
    kms_pb2_grpc.add_WatchServiceServicer_to_server(service, server)
    kms_pb2_grpc.add_ConfigurationReleaseServiceServicer_to_server(service, server)
    credentials = grpc.ssl_server_credentials(
        ((material.server_key.read_bytes(), material.server_cert.read_bytes()),),
        root_certificates=material.ca_cert.read_bytes(), require_client_auth=True,
    )
    port = server.add_secure_port("localhost:0", credentials)
    server.start()

    def make_tls(expected_identity=None):
        return mtls_from_files(
            tmp_path / "tls.crt", tmp_path / "tls.key", material.ca_cert,
            reload_interval=0.1, expected_identity=expected_identity,
        )

    try:
        yield service, f"localhost:{port}", make_tls, publish
    finally:
        service.allow_probe.set()
        service.finish_write.set()
        server.stop(grace=0).wait(timeout=5)


@pytest.mark.parametrize(
    ("auth_method", "expected_identity"), [("token", None), ("mtls", "different-client")]
)
def test_initial_probe_requires_mtls_identity_before_dispatch(workload, auth_method, expected_identity):
    service, address, make_tls, _ = workload
    service.store.whoami_auth_method = auth_method
    tls = make_tls(expected_identity)
    with pytest.raises(UnauthenticatedError):
        Client(address, namespace=NS, tls=tls)

    async def exercise():
        managed = AsyncClient(address, namespace=NS, tls=tls)
        with pytest.raises(UnauthenticatedError):
            async with managed:
                pytest.fail("context manager admitted an unexpected identity")
        assert managed.closed

        client = AsyncClient(address, namespace=NS, tls=tls)
        try:
            with pytest.raises(UnauthenticatedError):
                await client.get_parameter("key")
            with pytest.raises(UnauthenticatedError):
                await client.watch(lambda _: None)
            with pytest.raises(UnauthenticatedError):
                await client.watch_namespace(NS, lambda _: None)
        finally:
            await client.close()

    asyncio.run(exercise())
    assert service.probe_started.is_set()
    assert not service.reads and service.subscriptions.empty()


def test_cancelled_async_request_leaves_shared_probe_running(workload):
    service, address, make_tls, _ = workload
    tls = make_tls()
    service.allow_probe.clear()

    async def exercise():
        client = AsyncClient(address, namespace=NS, tls=tls, timeout=10)
        try:
            first = asyncio.create_task(client.get_parameter("key"))
            assert await asyncio.to_thread(service.probe_started.wait, 5)
            first.cancel()
            with pytest.raises(asyncio.CancelledError):
                await first
            assert not service.reads
            service.allow_probe.set()
            assert await asyncio.wait_for(client.get_parameter("key"), 5) == "1"
            assert service.reads == ["key"]
        finally:
            service.allow_probe.set()
            await client.close()

    asyncio.run(exercise())


@pytest.mark.parametrize("client_type", [Client, AsyncClient])
def test_projected_certificate_rotation_keeps_watch_and_inflight_write(workload, client_type, caplog):
    service, address, make_tls, publish = workload
    tls = make_tls(expected_identity="test-client")

    async def invoke(method, *args):
        if client_type is Client:
            return await asyncio.to_thread(method, *args)
        return await method(*args)

    async def exercise():
        client = client_type(address, namespace=NS, tls=tls, timeout=20)
        events = queue.Queue()
        if client_type is Client:
            loader = ReleaseLoader(client, ReleaseLoaderConfig(name="runtime", schema_version=0))
        else:
            loader = AsyncReleaseLoader(
                client, AsyncReleaseLoaderConfig(name="runtime", schema_version=0)
            )
        releases = asyncio.create_task(invoke(loader.run, lambda *_: pytest.fail("inactive track")))
        try:
            serial, session = await asyncio.to_thread(service.sessions.get, True, 5)
            assert serial == 1 and session
            await invoke(client.watch, lambda event: events.put(event.value))
            assert await asyncio.to_thread(events.get, True, 5) == "before"
            assert service.subscriptions.get_nowait() == (1, 0)
            assert await invoke(client.get_parameter, "key") == "1"

            # A poll between certificate and key replacement keeps the old channel.
            publish("mixed")
            assert await asyncio.to_thread(
                wait_until, lambda: any("mTLS" in msg for msg in caplog.messages)
            )
            assert await invoke(client.get_parameter, "key") == "1"

            # A valid chain that maps to another identity must never take over.
            publish(3)
            assert await asyncio.to_thread(service.wrong_identity.wait, 5)
            assert await invoke(client.get_parameter, "key") == "1"

            write = asyncio.create_task(invoke(client.put_parameter, "key", "during"))
            try:
                assert await asyncio.to_thread(events.get, True, 5) == "during"
                publish(2)

                async def wait_for_renewal():
                    # No unary may fail or cross identities during the switch.
                    while True:
                        serial = await invoke(client.get_parameter, "key")
                        if serial == "2":
                            return
                        assert serial == "1"
                        await asyncio.sleep(0.01)

                await asyncio.wait_for(wait_for_renewal(), 5)
            finally:
                service.finish_write.set()
                result = await write
            assert service.writes == [1] and result.version == 2
            assert await asyncio.to_thread(service.subscriptions.get, True, 5) == (2, 2)
            service.store.put_param("/prod/app/key", value="after")
            assert await asyncio.to_thread(events.get, True, 5) == "after"
            assert await asyncio.to_thread(service.sessions.get, True, 5) == (2, session)
        finally:
            loader.stop()
            try:
                await asyncio.wait_for(releases, 5)
            finally:
                await invoke(client.close)

    asyncio.run(exercise())
