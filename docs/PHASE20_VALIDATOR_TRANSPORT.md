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
```

Set `--host` to the interface used on the private network and restrict port
access to validator hosts. All three flags are required together. A node uses
its configured CA to verify client certificates and verifies both the peer CA
and server name on outbound connections. TLS mode uses TLS for the status RPC
as well. A client can call `status_call(..., tls_context=client_context)` with
the client context from `validator_contexts`.

The listener admits at most 64 concurrent connection handlers, with a
two-second socket timeout. The default-branch devnet may still use its existing
loopback test mode. Verify both transport modes with:

```bash
PYTHONPATH=. python3 tests/phase19_p2p_consensus.py
PYTHONPATH=. python3 tests/phase20_peer_tls.py
```

The CA grants transport access. The consensus validator set grants voting power
through independent Ed25519 signatures. Any trusted transport credential can
request status and forward valid signed messages. Certificate-to-validator
binding, credential revocation and rotation, WAN fault tests, and sustained
load tests are follow-up work before public-testnet readiness.
