"""Transport credentials for the Flock validator network."""

from contextlib import contextmanager
import ipaddress
from pathlib import Path
import socket
import ssl


def require_local_peer(host: str) -> None:
    try:
        address = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError("plaintext transport requires a literal loopback address") from exc
    if not address.is_loopback:
        raise ValueError("non-loopback Flock transport requires mutual TLS")


def validator_contexts(
    ca: Path, cert: Path, key: Path,
) -> tuple[ssl.SSLContext, ssl.SSLContext]:
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    server.verify_mode = ssl.CERT_REQUIRED
    client.hostname_checks_common_name = False
    for context in (server, client):
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cafile=str(ca))
        context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return server, client


@contextmanager
def connect_peer(
    host: str,
    port: int,
    *,
    timeout: float,
    context: ssl.SSLContext | None,
):
    if context is None:
        require_local_peer(host)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        if context is None:
            yield sock
        else:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                yield secure
