"""Transport credentials for the Flock validator network."""

from contextlib import contextmanager
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes

POLICY_MAX_BYTES = 65_536
HEX_32 = re.compile(r"[0-9a-f]{64}")


def _unique_fields(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("duplicate validator TLS policy field")
        values[key] = value
    return values


class ValidatorPeerPolicy:
    """Bind TLS leaf certificates and configured endpoints to validator keys."""

    def __init__(self, path: Path, validators: set[bytes], peers: tuple[tuple[str, int], ...]):
        self.path = path
        self.validator_keys = frozenset(key.hex() for key in validators)
        self.peer_names = frozenset(f"{host}:{port}" for host, port in peers)

    def _load(self):
        with self.path.open("rb") as handle:
            raw = handle.read(POLICY_MAX_BYTES + 1)
        if len(raw) > POLICY_MAX_BYTES:
            raise ValueError("validator TLS policy exceeds its size limit")
        policy = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_fields)
        if not isinstance(policy, dict) or set(policy) != {"validators", "peers"}:
            raise ValueError("validator TLS policy requires validators and peers")
        validators, peers = policy["validators"], policy["peers"]
        if not isinstance(validators, dict) or set(validators) != self.validator_keys:
            raise ValueError("TLS policy validator keys must match the consensus set")
        if not isinstance(peers, dict) or set(peers) != self.peer_names:
            raise ValueError("TLS policy endpoints must match configured peers")
        if any(not isinstance(key, str) or key not in self.validator_keys for key in peers.values()):
            raise ValueError("TLS policy endpoint has an unknown validator")
        allow = {}
        for key, fingerprints in validators.items():
            if not isinstance(fingerprints, list) or len(fingerprints) > 2:
                raise ValueError("use up to two TLS certificate fingerprints per validator")
            for value in fingerprints:
                if not isinstance(value, str) or not HEX_32.fullmatch(value) or value in allow:
                    raise ValueError("TLS certificate fingerprints must be unique lowercase SHA-256")
                allow[value] = key
        return allow, peers

    def validate_local_certificate(self, path: Path, validator_key: bytes):
        allow, _ = self._load()
        certificate = x509.load_pem_x509_certificate(path.read_bytes())
        fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
        if allow.get(fingerprint) != validator_key.hex():
            raise ValueError("local TLS certificate does not match the validator key")

    def verify(self, connection: ssl.SSLSocket, *, peer: tuple[str, int] | None = None):
        certificate = connection.getpeercert(binary_form=True)
        if not certificate:
            raise ValueError("TLS peer did not supply a certificate")
        allow, peers = self._load()
        validator = allow.get(hashlib.sha256(certificate).hexdigest())
        if validator is None:
            raise ValueError("TLS peer certificate is not authorized")
        if peer is not None and validator != peers.get(f"{peer[0]}:{peer[1]}"):
            raise ValueError("TLS peer certificate belongs to a different validator")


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
    server.num_tickets = 0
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
    policy: ValidatorPeerPolicy | None = None,
):
    if context is None:
        require_local_peer(host)
    with socket.create_connection((host, port), timeout=timeout) as sock:
        if context is None:
            yield sock
        else:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                if policy is not None:
                    policy.verify(secure, peer=(host, port))
                yield secure
