"""Helpers for building gRPC transport credentials (TLS / mTLS)."""

from __future__ import annotations

import hashlib
import ssl
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, overload

import grpc

from .errors import ConfigError

__all__ = ["ReloadingMTLS", "tls_from_files", "mtls_from_files", "tls_from_bytes"]


def _read(path: "str | Path") -> bytes:
    return Path(path).read_bytes()


def _stamp(path: Path) -> tuple[int, int, int, int, int]:
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def tls_from_files(ca_cert: "str | Path") -> grpc.ChannelCredentials:
    """Server-authenticated TLS trusting the given CA certificate (PEM)."""
    return grpc.ssl_channel_credentials(root_certificates=_read(ca_cert))


@dataclass(frozen=True)
class ReloadingMTLS:
    """File locations for an SDK-owned, automatically renewed mTLS channel."""

    client_cert: Path
    client_key: Path
    ca_cert: Path
    reload_interval: float
    expected_identity: str | None = None

    def __post_init__(self) -> None:
        interval = self.reload_interval
        if (
            isinstance(interval, bool)
            or not isinstance(interval, (float, int))
            or not 0 < interval <= threading.TIMEOUT_MAX
        ):
            raise ConfigError("reload_interval must be finite and positive within the platform timer limit")
        if self.expected_identity is not None and (
            not isinstance(self.expected_identity, str) or not self.expected_identity.strip()
        ):
            raise ConfigError("expected_identity must be a non-empty KMS client name")

    def _read(
        self, previous: tuple[bytes, ...] = ()
    ) -> tuple[tuple[bytes, ...], grpc.ChannelCredentials | None]:
        # Reopen the original paths on every pass. A projected volume swaps
        # its ..data symlink, so neither inode watches nor realpath() work.
        paths = self.client_cert, self.client_key, self.ca_cert
        before = tuple(map(_stamp, paths))
        cert, key, ca = map(_read, paths)
        if not cert or not key or not ca:
            raise ConfigError("empty mTLS file")
        generation = tuple(hashlib.sha256(data).digest() for data in (cert, key, ca))
        # Check that a mid-swap key matches the leaf before handing it to
        # gRPC. Never prompt a service for an encrypted private key password.
        if generation != previous:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            try:
                context.load_cert_chain(self.client_cert, self.client_key, password=b"")
                context.load_verify_locations(cafile=self.ca_cert)
            except ssl.SSLError:
                raise ConfigError("invalid mTLS certificate, private key or CA bundle") from None
        if before != tuple(map(_stamp, paths)):
            raise ConfigError("mTLS files changed during read")
        if generation == previous:
            return generation, None
        return generation, tls_from_bytes(ca, cert, key)


@overload
def mtls_from_files(
    client_cert: str | Path, client_key: str | Path, ca_cert: str | Path, *,
    reload_interval: None = None, expected_identity: None = None,
) -> grpc.ChannelCredentials: ...


@overload
def mtls_from_files(
    client_cert: str | Path, client_key: str | Path, ca_cert: str | Path, *,
    reload_interval: float, expected_identity: str | None = None,
) -> ReloadingMTLS: ...


def mtls_from_files(
    client_cert: "str | Path",
    client_key: "str | Path",
    ca_cert: "str | Path",
    *,
    reload_interval: float | None = None,
    expected_identity: str | None = None,
) -> grpc.ChannelCredentials | ReloadingMTLS:
    """Use a fixed PEM pair or poll the files every reload_interval seconds.

    Pass the result to Client or AsyncClient via tls=. With renewal enabled,
    expected_identity pins the KMS client name even on first use. Without an
    interval the result remains an ordinary grpc.ChannelCredentials.
    """
    if reload_interval is not None:
        return ReloadingMTLS(
            Path(client_cert).absolute(), Path(client_key).absolute(),
            Path(ca_cert).absolute(), reload_interval, expected_identity,
        )
    if expected_identity is not None:
        raise ConfigError("expected_identity requires reload_interval")
    return grpc.ssl_channel_credentials(
        root_certificates=_read(ca_cert),
        private_key=_read(client_key),
        certificate_chain=_read(client_cert),
    )


def tls_from_bytes(
    ca_cert: Optional[bytes] = None,
    client_cert: Optional[bytes] = None,
    client_key: Optional[bytes] = None,
) -> grpc.ChannelCredentials:
    """Build channel credentials from in-memory PEM bytes."""
    return grpc.ssl_channel_credentials(
        root_certificates=ca_cert,
        private_key=client_key,
        certificate_chain=client_cert,
    )
