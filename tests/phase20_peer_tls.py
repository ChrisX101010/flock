"""Exercise the existing consensus node over mutual TLS on loopback."""

from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from phase19_p2p_consensus import HOST, NodeProcess, free_port, make_fixture, wait_until
from tools.p2p_consensus import status_call
from tools.peer_tls import ValidatorPeerPolicy, require_local_peer, validator_contexts


def issue_certificate(root: Path, name: str, issuer=None):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    is_ca = issuer is None
    issuer_key, issuer_name = (key, subject) if is_ca else issuer
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=not is_ca, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=is_ca,
                crl_sign=is_ca, encipher_only=False, decipher_only=False,
            ),
            True,
        )
    )
    if not is_ca:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(HOST))]), False,
        ).add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            False,
        )
    cert_path = root / f"{name}.pem"
    key_path = root / f"{name}.key"
    cert_path.write_bytes(builder.sign(issuer_key, hashes.SHA256()).public_bytes(
        serialization.Encoding.PEM,
    ))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return cert_path, key_path, (key, subject)


def must_reject(operation, errors):
    try:
        operation()
    except errors:
        return
    raise AssertionError("connection was accepted")


def pin(path):
    return x509.load_pem_x509_certificate(path.read_bytes()).fingerprint(hashes.SHA256()).hex()


def write_policy(path, entries, peers):
    tmp = path.with_suffix(".next")
    tmp.write_text(json.dumps({"validators": entries, "peers": peers}), encoding="utf-8")
    tmp.replace(path)


def main():
    must_reject(lambda: require_local_peer("0.0.0.0"), ValueError)
    with tempfile.TemporaryDirectory(prefix="flock-phase20-") as tmp:
        root = Path(tmp)
        ca, _, issuer = issue_certificate(root, "validator-ca")
        seeds, public_keys, validators, record, record_path = make_fixture(root)
        ports = [free_port() for _ in seeds]
        credentials = [issue_certificate(root, f"validator-{i}", issuer)[:2] for i in range(len(seeds))]
        entries = {key.hex(): [pin(credentials[i][0])] for i, key in enumerate(public_keys)}
        nodes = []
        for i, seed in enumerate(seeds):
            cert, key = credentials[i]
            policy = root / f"policy-{i}.json"
            peers = {f"{HOST}:{ports[j]}": v.hex() for j, v in enumerate(public_keys) if j != i}
            write_policy(policy, entries, peers)
            nodes.append(NodeProcess(
                index=i, port=ports[i], root=root, seed=seed, validators=validators,
                all_ports=ports, record_path=record_path, round_timeout=3,
                tls_paths=(ca, cert, key, policy),
            ))
        proposer = public_keys.index(validators.proposer(0, 0).public_key)
        try:
            for i in [i for i in range(len(nodes)) if i != proposer] + [proposer]:
                nodes[i].start()
            wait_until("mutual TLS consensus finality", lambda: all(
                node.status().finalized_block_hash == record.block_hash for node in nodes
            ))
            node = nodes[proposer]
            anonymous = ssl.create_default_context(cafile=str(ca))
            must_reject(lambda: status_call(HOST, node.port, tls_context=anonymous),
                        (ssl.SSLError, EOFError, ConnectionError))
            _, _, other_issuer = issue_certificate(root, "other-ca")
            other_cert, other_key, _ = issue_certificate(root, "other-client", other_issuer)
            unknown = ssl.create_default_context(cafile=str(ca))
            unknown.load_cert_chain(str(other_cert), str(other_key))
            must_reject(lambda: status_call(HOST, node.port, tls_context=unknown),
                        (ssl.SSLError, EOFError, ConnectionError))
            must_reject(lambda: status_call("localhost", node.port, tls_context=node.tls_client),
                        ssl.SSLCertVerificationError)
            must_reject(lambda: status_call(HOST, node.port), (OSError, EOFError))
            assert node.status().finalized_block_hash == record.block_hash
            print("PHASE20_MUTUAL_TLS_FINALITY_AND_PEER_REJECTIONS=GREEN")

            peer = next(i for i in range(len(nodes)) if i != proposer)
            policy_path = root / f"policy-{proposer}.json"
            expected = {f"{HOST}:{ports[j]}": v.hex() for j, v in enumerate(public_keys)
                        if j != proposer}
            rotated_cert, rotated_key, _ = issue_certificate(root, "rotated", issuer)
            rotated_client = validator_contexts(ca, rotated_cert, rotated_key)[1]
            rotated_probe = lambda: status_call(HOST, node.port, tls_context=rotated_client)
            must_reject(rotated_probe, (ssl.SSLError, EOFError, ConnectionError))
            entries[public_keys[peer].hex()].append(pin(rotated_cert))
            write_policy(policy_path, entries, expected)
            assert rotated_probe().finalized_block_hash == record.block_hash
            previous_probe = lambda: status_call(HOST, node.port, tls_context=nodes[peer].tls_client)
            assert previous_probe().finalized_block_hash == record.block_hash
            entries[public_keys[peer].hex()] = [pin(rotated_cert)]
            write_policy(policy_path, entries, expected)
            must_reject(previous_probe, (ssl.SSLError, EOFError, ConnectionError))
            assert rotated_probe().finalized_block_hash == record.block_hash

            probe_policy_path = root / "probe-policy.json"
            probe_policy = ValidatorPeerPolicy(
                probe_policy_path, set(public_keys), ((HOST, node.port),),
            )
            write_policy(probe_policy_path, entries, {f"{HOST}:{node.port}": public_keys[proposer].hex()})
            must_reject(lambda: probe_policy.validate_local_certificate(
                rotated_cert, public_keys[proposer],
            ), ValueError)
            peer_probe = lambda: status_call(
                HOST, node.port, tls_context=rotated_client, tls_policy=probe_policy,
            )
            assert peer_probe().public_key == public_keys[proposer]
            duplicate = {**entries, public_keys[proposer].hex(): [pin(rotated_cert)]}
            write_policy(probe_policy_path, duplicate,
                         {f"{HOST}:{node.port}": public_keys[proposer].hex()})
            must_reject(peer_probe, ValueError)
            write_policy(probe_policy_path, entries, {f"{HOST}:{node.port}": public_keys[peer].hex()})
            must_reject(peer_probe, ValueError)
            entries[public_keys[peer].hex()] = []
            write_policy(policy_path, entries, expected)
            must_reject(rotated_probe, (ssl.SSLError, EOFError, ConnectionError))
            print("PHASE20_VALIDATOR_CERTIFICATE_BINDING_ROTATION_REVOCATION=GREEN")
        finally:
            for node in nodes:
                node.stop()


if __name__ == "__main__":
    main()
