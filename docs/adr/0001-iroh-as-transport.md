# 0001: iroh as the transport

## Context

The Net needs a transport that connects two devices by public key, also when both are behind NAT. The two candidates were iroh and libp2p.

## Decision

Use iroh. It has one transport, QUIC. It dials by key. It starts a connection through a relay and moves it to a direct path when one opens. In comparison, libp2p is a larger modular toolkit, and we do not need that choice of parts.

## Consequences

- iroh types stay inside `net-core`, wrapped in newtypes, so the transport can be replaced later without changing `net-cli`.
- We configure iroh and do not reimplement what it provides.
