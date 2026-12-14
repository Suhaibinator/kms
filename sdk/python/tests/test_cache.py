from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from kms_paramstore import Client, Page
from kms_paramstore._gen import kms_pb2
from kms_paramstore.async_watch import AsyncSubscriptionManager
from kms_paramstore.cache import Cache
from kms_paramstore.watch import _SubManager
from tests.conftest import NS, NS_APP, NS_ENV
from tests.helpers import wait_until


def _client(addr, ttl):
    return Client(addr, namespace=NS, insecure=True, cache_ttl=ttl)


@pytest.mark.parametrize("use_async", [False, True])
def test_reconcile_invalidates_point_reads_only_in_complete_namespaces(use_async):
    cache = Cache(60)
    pending = {}
    for app in ("complete", "capped", "failed", "unwatched"):
        # Point reads and in-flight RPCs have no corresponding watch records.
        cache.put_param(f"/prod/{app}/deleted", 0, "current", "stale")
        pending[app] = cache.begin_parameter_read(f"/prod/{app}/pending")

    def next_token(ns, page_token):
        if not page_token:
            return "next"
        if ns.app == "failed":
            raise RuntimeError("second page unavailable")
        return "next" if ns.app == "capped" else ""

    def sync_list(ns, _prefix, page_token):
        return kms_pb2.ListParametersResponse(next_page_token=next_token(ns, page_token))

    async def async_list(ns, *, page_token):
        return Page((), next_page_token=next_token(ns, page_token))

    client = SimpleNamespace(
        _cache=cache, _list_parameters_raw=sync_list, _list_parameters_ref=async_list,
    )
    manager = AsyncSubscriptionManager(client) if use_async else _SubManager(client)
    manager._namespaces.update({("prod", app) for app in ("complete", "capped", "failed")})
    if use_async:
        asyncio.run(manager._reconcile_once())
    else:
        manager._reconcile()

    for app, token in pending.items():
        cache.put_param_if_unchanged(token, 0, "", "late")
        cache.end_read(token)
        assert cache.get_param(f"/prod/{app}/deleted", 0, "current") == (
            None if app == "complete" else "stale"
        )
        assert cache.get_param(f"/prod/{app}/pending", 0, "") == (
            None if app == "complete" else "late"
        )


def test_parameter_cache_hit_avoids_refetch(server):
    addr, store = server
    c = _client(addr, ttl=30)
    try:
        c.put_parameter("c/p", "v1")
        assert c.get_parameter("c/p") == "v1"  # fills cache
        # Mutate the store directly (server-side), bypassing the client cache.
        store.put_param(NS_ENV, NS_APP, "c/p", value="v2")
        # A cache hit still returns the old value.
        assert c.get_parameter("c/p") == "v1"
    finally:
        c.close()


def test_parameter_cache_ttl_expiry(server):
    addr, store = server
    c = _client(addr, ttl=0.05)
    try:
        c.put_parameter("c/ttl", "v1")
        assert c.get_parameter("c/ttl") == "v1"
        store.put_param(NS_ENV, NS_APP, "c/ttl", value="v2")
        # Once the short TTL lapses the next read misses the cache and refetches.
        assert wait_until(lambda: c.get_parameter("c/ttl") == "v2", timeout=2)
    finally:
        c.close()


def test_put_invalidates_cache(server):
    addr, _store = server
    c = _client(addr, ttl=30)
    try:
        c.put_parameter("c/inv", "v1")
        assert c.get_parameter("c/inv") == "v1"
        # Writing through the client invalidates its cache.
        c.put_parameter("c/inv", "v2")
        assert c.get_parameter("c/inv") == "v2"
    finally:
        c.close()


def test_secret_plaintext_is_never_cached(server):
    addr, store = server
    c = _client(addr, ttl=30)
    try:
        c.put_secret("c/s", b"one")
        assert c.get_secret("c/s").value == b"one"
        # A server-side change is visible immediately despite a nonzero cache TTL.
        store.secrets[(NS_ENV, NS_APP, "c/s")]["versions"].append((b"two", "application/octet-stream"))
        assert c.get_secret("c/s").value == b"two"
        c.put_secret("c/s", b"three")
        assert c.get_secret("c/s").value == b"three"
    finally:
        c.close()


def test_secret_reads_do_not_depend_on_snapshot_cache_invalidation(server):
    addr, store = server
    c = _client(addr, ttl=30)
    try:
        c.put_secret("c/snapshot", b"one")
        assert c.get_secret("c/snapshot").value == b"one"
        store.secrets[(NS_ENV, NS_APP, "c/snapshot")]["versions"].append(
            (b"two", "application/octet-stream")
        )
        sub = c._subs()
        with sub._lock:
            sub._stream_namespaces = [(NS_ENV, NS_APP)]
        sub._apply_snapshot(kms_pb2.Snapshot(), 10)
        assert c.get_secret("c/snapshot").value == b"two"
    finally:
        c.close()


def test_secret_bypasses_cache(server):
    addr, store = server
    c = _client(addr, ttl=30)
    try:
        c.put_secret("c/gated", b"one")
        assert c.get_secret("c/gated").value == b"one"
        # Secret reads see server-side changes immediately.
        store.secrets[(NS_ENV, NS_APP, "c/gated")]["versions"].append((b"two", "application/octet-stream"))
        assert c.get_secret("c/gated").value == b"two"
    finally:
        c.close()


def test_disabled_cache_always_refetches(server):
    addr, store = server
    c = _client(addr, ttl=0)  # disabled
    try:
        c.put_parameter("c/none", "v1")
        assert c.get_parameter("c/none") == "v1"
        store.put_param(NS_ENV, NS_APP, "c/none", value="v2")
        assert c.get_parameter("c/none") == "v2"
    finally:
        c.close()
