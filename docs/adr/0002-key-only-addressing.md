# 0002: nodes are addressed only by key

## Context

A packet travels to an IP address and a port, so something must turn a node key into an address. The question is whether a user or a caller of the API ever supplies that address.

## Decision

No public API and no command-line flag takes the network address of a peer. Address lookup is a pluggable service chosen in `NodeConfig`: `Public` uses the n0 lookup servers, `Local` is an in-memory directory for tests. Lookup through a DHT is planned.

## Consequences

- Today two nodes on different machines depend on the n0 lookup servers. Phase 1b removes this dependency.
