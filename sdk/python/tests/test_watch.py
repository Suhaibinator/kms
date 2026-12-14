from __future__ import annotations

import asyncio
import threading
import time

import pytest

import kms_paramstore.async_watch as async_watch_module
import kms_paramstore.watch as watch_module
from kms_paramstore import AsyncClient, Client, EventType, ParameterValue
from kms_paramstore._gen import kms_pb2
from kms_paramstore._refs import NamespaceRef
from tests.conftest import NS, NS_APP, NS_ENV
from tests.helpers import wait_until


def _namespaces(store):
    """All (env, app) namespaces currently subscribed server-side."""
    out = []
    for s in store.subs:
        out.extend(s.namespaces)
    return out


def _disconnect(sub):
    with sub.cond:
        sub.closed = True
        sub.cond.notify()


def test_watch_fires_for_every_key_in_namespace(client, server):
    # The namespace is the unit of subscription: a plain watch(cb) receives
    # every change in the client's namespace, including keys it never named.
    _addr, store = server
    received = []
    lock = threading.Lock()

    def cb(ev):
        with lock:
            received.append(ev)

    stop = client.watch(cb)
    try:
        assert wait_until(lambda: (NS_ENV, NS_APP) in _namespaces(store)), "namespace not subscribed"
        store.put_param(NS_ENV, NS_APP, "w/a", value="v1")
        assert wait_until(lambda: any(e.key == "w/a" for e in received)), "no event delivered"
        with lock:
            ev = next(e for e in received if e.key == "w/a")
        assert ev.type == EventType.PUT
        assert ev.value == "v1"
        assert ev.namespace == "prod/app"
        assert ev.path == "/prod/app/w/a"

        # A change to an unrelated key in the same namespace is delivered too.
        store.put_param(NS_ENV, NS_APP, "totally/other", value="z")
        assert wait_until(lambda: any(e.key == "totally/other" for e in received)), \
            "namespace subscriber missed a key it never selected"
    finally:
        stop()


def test_watch_namespace_other(client, server):
    # watch_namespace subscribes to another namespace the client is authorized
    # for; the callback filters keys by its own convention.
    _addr, store = server
    received = []
    stop = client.watch_namespace("other/svc", lambda ev: received.append(ev))
    try:
        assert wait_until(lambda: ("other", "svc") in _namespaces(store))
        store.put_param("other", "svc", "k", value="1")
        assert wait_until(lambda: any(e.key == "k" and e.namespace == "other/svc" for e in received))
    finally:
        stop()


def test_namespace_added_during_subscribe_restarts_stream(client, server, monkeypatch):
    _addr, store = server
    subscribe = client._watch_stub.Subscribe
    received = []

    def subscribe_with_new_namespace(*args, **kwargs):
        # The original registration has been constructed, but the manager
        # has no gRPC call to cancel yet.
        monkeypatch.setattr(client._watch_stub, "Subscribe", subscribe)
        client.watch_namespace("other/svc", received.append)
        return subscribe(*args, **kwargs)

    monkeypatch.setattr(client._watch_stub, "Subscribe", subscribe_with_new_namespace)
    client.watch(received.append)
    assert wait_until(lambda: ("other", "svc") in _namespaces(store))
    store.put_param("/other/svc/key", value="two")
    store.put_param("/prod/app/key", value="one")
    assert wait_until(lambda: {ev.value for ev in received} == {"one", "two"})


def test_expanded_watch_requests_snapshot_then_resumes(client, server):
    _addr, store = server
    store.put_param("/other/svc/key", value="already there")
    _, revision = store.put_param("/prod/app/key", value="initial")
    client.watch(lambda _: None)
    assert wait_until(lambda: client.current_revision == revision)

    received = []
    client.watch_namespace("other/svc", received.append)
    assert wait_until(lambda: bool(received))
    assert received[0].value == "already there"
    expanded = next(sub for sub in store.subs if ("other", "svc") in sub.namespaces)
    assert expanded.last_seen_revision == 0
    _disconnect(expanded)
    assert wait_until(lambda: any(s.last_seen_revision == revision for s in store.subs))


@pytest.mark.parametrize("via_parameter", [False, True])
def test_async_adding_namespace_keeps_both_subscriptions_live(server, via_parameter):
    addr, store = server
    store.put_param("/prod/app/key", value="before")
    store.put_param("/other/svc/key", value="initial")

    class Config:
        field = ParameterValue("/other/svc/key")

    async def exercise():
        async with AsyncClient(addr, namespace=NS, insecure=True) as client:
            original = asyncio.Queue()
            added = asyncio.Queue()
            await client.watch(original.put_nowait)
            assert (await asyncio.wait_for(original.get(), timeout=5)).value == "before"

            if via_parameter:
                cfg = Config()
                await client.resolve(cfg)
                cfg.field.on_change(lambda old, new: added.put_nowait(new))
            else:
                await client.watch_namespace("other/svc", lambda ev: added.put_nowait(ev.value))
                assert await asyncio.wait_for(added.get(), timeout=5) == "initial"
            assert await asyncio.to_thread(wait_until, lambda: ("other", "svc") in _namespaces(store))
            expanded = next(sub for sub in store.subs if ("other", "svc") in sub.namespaces)
            assert expanded.last_seen_revision == 0
            store.put_param("/other/svc/key", value="new")
            _, revision = store.put_param("/prod/app/key", value="after")
            assert (await asyncio.wait_for(original.get(), timeout=5)).value == "after"
            assert await asyncio.wait_for(added.get(), timeout=5) == "new"
            assert client.watch_status.state == "connected"
            _disconnect(expanded)
            assert await asyncio.to_thread(
                wait_until, lambda: any(s.last_seen_revision == revision for s in store.subs)
            )

    asyncio.run(exercise())


def test_namespace_change_interrupts_reconnect_backoff(client, server, monkeypatch):
    _addr, store = server
    monkeypatch.setattr(watch_module, "backoff_delay", lambda _: 60.0)
    client.watch(lambda _: None)
    assert wait_until(lambda: bool(store.subs))
    _disconnect(store.subs[0])
    assert wait_until(lambda: client.watch_status.state == "reconnecting")
    client.watch_namespace("other/svc", lambda _: None)
    assert wait_until(lambda: ("other", "svc") in _namespaces(store))


def test_async_namespace_change_interrupts_reconnect_backoff(server, monkeypatch):
    addr, store = server
    monkeypatch.setattr(async_watch_module, "backoff_delay", lambda _: 60.0)

    async def exercise():
        async with AsyncClient(addr, namespace=NS, insecure=True) as client:
            await client.watch(lambda _: None)
            assert await asyncio.to_thread(wait_until, lambda: bool(store.subs))
            _disconnect(store.subs[0])
            assert await asyncio.to_thread(wait_until, lambda: client.watch_status.state == "reconnecting")
            await client.watch_namespace("other/svc", lambda _: None)
            assert await asyncio.to_thread(wait_until, lambda: ("other", "svc") in _namespaces(store))

    asyncio.run(exercise())


def test_watch_stop_unregisters(client, server):
    _addr, store = server
    hits = []
    stop = client.watch(lambda ev: hits.append(ev))
    assert wait_until(lambda: (NS_ENV, NS_APP) in _namespaces(store))
    stop()
    # Namespaces are add-only (matching the Go SDK): the subscription stays up on
    # the namespace after the last watcher stops — dropping it would send an empty
    # subscription, which the server rejects (and would spin the reconnect loop).
    # What must stop is delivery to the stopped callback.
    hits.clear()
    store.put_param(NS_ENV, NS_APP, "x/a", value="v")
    time.sleep(0.3)  # let any delivery happen; the stopped watcher must get none
    assert hits == [], "stopped watcher still received events"
    assert (NS_ENV, NS_APP) in _namespaces(store), "namespace must stay subscribed (add-only)"


def test_hot_reload_on_by_default(client, server):
    _addr, store = server
    store.put_param(NS_ENV, NS_APP, "dyn/rate", value="1")

    class Cfg:
        rate = ParameterValue("dyn/rate")  # hot reload on by default

    cfg = Cfg()
    changes = []
    lock = threading.Lock()

    client.resolve(cfg)
    assert cfg.rate.get() == "1"

    cfg.rate.on_change(lambda old, new: (lock.acquire(), changes.append((old, new)), lock.release()))

    # A non-static field subscribes to the client's namespace.
    assert wait_until(lambda: (NS_ENV, NS_APP) in _namespaces(store))
    store.put_param(NS_ENV, NS_APP, "dyn/rate", value="2")

    assert wait_until(lambda: cfg.rate.get() == "2"), "value did not hot-reload"
    assert wait_until(lambda: len(changes) >= 1), "on_change did not fire"
    with lock:
        assert ("1", "2") in changes


def test_static_parameter_does_not_subscribe(client, server):
    _addr, store = server
    store.put_param(NS_ENV, NS_APP, "cfg/log", value="text")

    class Cfg:
        log = ParameterValue("cfg/log", static=True)

    cfg = Cfg()
    client.resolve(cfg)
    assert cfg.log.get() == "text"

    # A static field opens no subscription at all.
    store.put_param(NS_ENV, NS_APP, "cfg/log", value="json")
    assert not store.subs, "static parameter should not register a subscription"
    assert cfg.log.get() == "text"


def test_namespace_subscription_shared(client, server):
    _addr, store = server
    store.put_param(NS_ENV, NS_APP, "a", value="1")
    store.put_param(NS_ENV, NS_APP, "b", value="2")

    class Cfg:
        a = ParameterValue("a")
        b = ParameterValue("b")

    cfg = Cfg()
    client.resolve(cfg)
    # Both non-static fields share the single namespace subscription.
    assert wait_until(lambda: (NS_ENV, NS_APP) in _namespaces(store))
    assert wait_until(lambda: sum(1 for n in _namespaces(store) if n == (NS_ENV, NS_APP)) == 1)


def test_env_pinned_does_not_hot_reload(client, server, monkeypatch):
    _addr, store = server
    store.put_param(NS_ENV, NS_APP, "dyn/pinned", value="store-value")
    monkeypatch.setenv("PINNED", "env-value")

    class Cfg:
        pinned = ParameterValue("dyn/pinned", env_var="PINNED")  # not static, but pinned

    cfg = Cfg()
    client.resolve(cfg)
    assert cfg.pinned.get() == "env-value"

    # An env-pinned value never subscribes, so a store change has no code path
    # to reach it — assert deterministically.
    store.put_param(NS_ENV, NS_APP, "dyn/pinned", value="changed")
    assert (NS_ENV, NS_APP) not in _namespaces(store)
    assert cfg.pinned.get() == "env-value"


def test_heartbeat_ack(server):
    addr, store = server
    c = Client(addr, namespace=NS, insecure=True)
    try:
        store.put_param(NS_ENV, NS_APP, "hb/p", value="v")  # revision -> 1
        stop = c.watch(lambda ev: None)
        assert wait_until(lambda: len(store.subs) >= 1)
        rev = store.heartbeat()
        assert wait_until(lambda: store.subs and store.subs[0].acked >= rev), "no ack for heartbeat"
        stop()
    finally:
        c.close()


def test_deleted_param_reverts_via_reconnect_snapshot(server):
    # A parameter deleted while the stream was disconnected past the replay
    # window must be recovered from the reconnect snapshot diff and revert the
    # field to its configured default (Go parity M3).
    addr, store = server
    c = Client(addr, namespace=NS, insecure=True)
    try:
        store.put_param(NS_ENV, NS_APP, "dp/rate", value="5")

        class Cfg:
            rate = ParameterValue("dp/rate", default="1")  # hot reload on

        cfg = Cfg()
        changes = []
        c.resolve(cfg)
        assert cfg.rate.get() == "5"
        cfg.rate.on_change(lambda old, new: changes.append((old, new)))
        assert wait_until(lambda: len(store.subs) >= 1)

        # Delete server-side WITHOUT broadcasting (the client misses the event),
        # bump the revision, then force a reconnect so a fresh snapshot omits it.
        with store.lock:
            store.params.pop((NS_ENV, NS_APP, "dp/rate"), None)
            store._next_rev()
        for sub in list(store.subs):
            with sub.cond:
                sub.closed = True
                sub.cond.notify()

        assert wait_until(lambda: cfg.rate.get() == "1", timeout=10), "did not revert to default"
        assert wait_until(lambda: ("5", "1") in changes), "on_change did not fire the revert"
    finally:
        c.close()


def test_deleted_param_reverts_via_reconcile_notfound(server):
    # The periodic reconcile lists the whole namespace; a registered parameter
    # absent from that listing was deleted while the stream missed the event and
    # must revert to default — not be swallowed (Go parity M3).
    addr, store = server
    c = Client(addr, namespace=NS, insecure=True)
    try:
        _, initial_rev = store.put_param(NS_ENV, NS_APP, "dp/rl", value="5")

        class Cfg:
            rate = ParameterValue("dp/rl", default="1")

        cfg = Cfg()
        changes = []
        c.resolve(cfg)
        cfg.rate.on_change(lambda old, new: changes.append((old, new)))
        assert wait_until(lambda: len(store.subs) >= 1)
        # Server-side registration happens before the initial snapshot is
        # delivered. Wait until the client has applied that snapshot so this
        # test isolates a deletion missed *after* initial synchronization.
        assert wait_until(lambda: c._subs()._get_rev() >= initial_rev)

        # Delete server-side (missed by the stream), then run reconcile directly.
        with store.lock:
            store.params.pop((NS_ENV, NS_APP, "dp/rl"), None)
        c._subs()._reconcile()

        assert wait_until(lambda: cfg.rate.get() == "1"), "reconcile did not revert to default"
        assert wait_until(lambda: ("5", "1") in changes)
    finally:
        c.close()


def test_reconcile_page_cap_is_incomplete(client, monkeypatch):
    calls = []

    def list_page(_ns, _key_prefix, page_token):
        calls.append(page_token)
        return kms_pb2.ListParametersResponse(next_page_token="more")

    monkeypatch.setattr(watch_module, "_MAX_RECONCILE_PAGES", 2)
    monkeypatch.setattr(client, "_list_parameters_raw", list_page)

    present = client._subs()._reconcile_namespace(NamespaceRef(NS_ENV, NS_APP), 0)

    assert present is None, "a capped, partially listed namespace must be incomplete"
    assert calls == ["", "more"]


def test_reconcile_reports_missed_delete_to_namespace_watcher(client, server):
    _addr, store = server
    store.put_param("/prod/app/key", value="present")
    received = []
    client.watch(received.append)
    assert wait_until(lambda: bool(received))
    with store.lock:
        del store.params[(NS_ENV, NS_APP, "key")]
    client._subs()._reconcile()
    assert wait_until(lambda: len(received) == 2)
    assert received[1].type == EventType.DELETE
    assert received[1].path == "/prod/app/key"


def test_no_default_keeps_last_known_on_delete(server):
    # With no default, a deletion keeps the last-known value (apps rarely want
    # config to vanish underneath them).
    addr, store = server
    c = Client(addr, namespace=NS, insecure=True)
    try:
        store.put_param(NS_ENV, NS_APP, "dp/keep", value="7")

        class Cfg:
            v = ParameterValue("dp/keep")  # no default

        cfg = Cfg()
        c.resolve(cfg)
        assert wait_until(lambda: len(store.subs) >= 1)
        with store.lock:
            store.params.pop((NS_ENV, NS_APP, "dp/keep"), None)
        c._subs()._reconcile()
        time.sleep(0.1)
        assert cfg.v.get() == "7", "value with no default should be kept on delete"
    finally:
        c.close()


def test_stale_reconcile_write_is_fenced(server):
    # A reconcile/reconnect read that raced a newer live event must be dropped so
    # it cannot regress a fresher value (Go parity M2).
    addr, store = server
    c = Client(addr, namespace=NS, insecure=True)
    try:
        store.put_param(NS_ENV, NS_APP, "sf/k", value="1")

        class Cfg:
            v = ParameterValue("sf/k")

        cfg = Cfg()
        c.resolve(cfg)
        assert wait_until(lambda: len(store.subs) >= 1)
        sub = c._subs()
        rk = (NS_ENV, NS_APP, "sf/k")

        # A newer live event applies "2" at revision 5.
        sub._set_value(rk, "2", True, 2, 5, reconcile=False)
        assert wait_until(lambda: cfg.v.get() == "2")

        # A reconcile read captured at an older snapshot revision (3) must NOT
        # regress the value back to "1".
        sub._set_value(rk, "1", True, 1, 3, reconcile=True)
        time.sleep(0.1)
        assert cfg.v.get() == "2", "stale reconcile write regressed a newer value"

        # A live event older than what we already applied is likewise dropped.
        sub._set_value(rk, "0", True, 1, 4, reconcile=False)
        time.sleep(0.1)
        assert cfg.v.get() == "2", "stale live event regressed a newer value"

        # A delete must retain its revision fence. Dropping the known entry would
        # allow this older reconcile result to resurrect the key.
        sub._set_value(rk, "", False, 0, 6, reconcile=False)
        sub._set_value(rk, "stale", True, 1, 5, reconcile=True)
        with sub._lock:
            assert not sub._known[rk].present
            assert sub._known[rk].rev == 6
    finally:
        c.close()


def test_reconnect_after_server_restart(server):
    # The subscription should recover values after a transient stream failure.
    addr, store = server
    c = Client(addr, namespace=NS, insecure=True)
    try:
        store.put_param(NS_ENV, NS_APP, "rc/p", value="1")

        class Cfg:
            p = ParameterValue("rc/p")  # hot reload on by default

        cfg = Cfg()
        c.resolve(cfg)
        assert wait_until(lambda: len(store.subs) >= 1)

        # Drop the active server-side stream; the client must reconnect.
        for sub in list(store.subs):
            with sub.cond:
                sub.closed = True
                sub.cond.notify()
        # After reconnection a new change still propagates.
        assert wait_until(lambda: len(store.subs) >= 1, timeout=10)
        store.put_param(NS_ENV, NS_APP, "rc/p", value="2")
        assert wait_until(lambda: cfg.p.get() == "2", timeout=10), "did not recover after reconnect"
    finally:
        c.close()
