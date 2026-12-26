# 0002: nodes are addressed only by key

## Context

A packet travels to an IP address and a port, so something must turn a node key into an address. The question is if a user or a caller of the API ever supplies that address.

## Decision

No public API and no command-line flag takes the network address of a peer. Address lookup is a pluggable service chosen in `NodeConfig`: `Public` uses the n0 lookup servers, `Local` is an in-memory directory for tests. Later records added `Off`, with no lookup, and `OwnRelays`, where a node dials each key at its own relay ([ADR 0011](0011-own-relay.md)). Lookup through a DHT is planned.

## Consequences

- When this record was written, two nodes on different machines depended on the n0 lookup servers. A node on own relays or on the shared relay does not: [ADR 0011](0011-own-relay.md).
