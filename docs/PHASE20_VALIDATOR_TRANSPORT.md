# Phase 20 validator transport

The Phase 19 consensus node supports mutual TLS 1.3 for its peer RPC. The
existing devnet test mode accepts literal loopback addresses without TLS.
Transport authentication leaves the consensus vote format, signature checks,
quorum rules and WAL intact.

For a private devnet, issue a separate certificate and key per validator from a
CA reserved for the validator network. Each certificate needs both server and
client authentication usage. Put the IP or DNS name configured in other nodes'
`--peer` entries in the certificate's subject alternative names. Restrict
access to the key file to the validator service account.

Add these flags to each node's existing invocation:

```text
--tls-ca /etc/flock/validator-ca.pem
--tls-cert /etc/flock/node.pem
--tls-key /etc/flock/node.key
--tls-peer-policy /etc/flock/peer-policy.json
```

Set `--host` to the interface used on the private network and restrict port
access to validator hosts. Supply all four TLS flags together. A node verifies
the peer CA in both directions and the server name on outbound connections.
It checks each leaf certificate against the peer policy before accepting a
request or sending a consensus message.

| JSON field | Contents |
| --- | --- |
| `validators` | Every Ed25519 public key in the consensus set, as lowercase hex, mapped to zero, one or two distinct lowercase SHA-256 fingerprints of DER-encoded leaf certificates. |
| `peers` | Every endpoint from this node's `--peer` flags, spelled as `HOST:PORT` and mapped to its validator's Ed25519 public key. |

The node verifies at startup that its leaf certificate is assigned to its
consensus key. Inbound TLS connections require a certificate assigned to a
validator. Outbound connections require the certificate assigned to that
endpoint. To check a status response with the same endpoint policy, call
`status_call(..., tls_context=client_context, tls_policy=policy)`.

Write the policy to a temporary file in the same directory and replace it
atomically. Each new TLS connection reads the current policy. To rotate a
leaf certificate, distribute both fingerprints, restart the affected node
with the new certificate and key, then remove the old fingerprint. An empty
list revokes a validator's transport access without changing its voting power.
Coordinate policy rollout across peers. An invalid or unreadable policy
rejects new connections. Revocation applies to new connections, and existing
connections retain the socket timeout. CA rotation needs its own trust-store
and certificate rollout.

The listener admits at most 64 concurrent connection handlers, with a
two-second socket timeout. The default-branch devnet may still use its existing
loopback test mode. Verify both transport modes with:

```bash
PYTHONPATH=. python3 tests/phase19_p2p_consensus.py
PYTHONPATH=. python3 tests/phase20_peer_tls.py
```

The CA and peer policy jointly govern transport access. The consensus
validator set grants voting power through independent Ed25519 signatures.
Authorized validators can request status and relay signed messages. WAN fault
tests, sustained load and multi-host certificate rollout exercises remain
before public-testnet readiness.
