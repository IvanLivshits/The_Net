# Phase 0 findings: network tests

## What we tested

Two nodes connect by public key instead of IP (Rust + iroh 1.x) and exchange a
4-byte echo once per second over QUIC. We checked whether they find each other,
whether a direct path opens, and what happens when a node changes network.

Setup: two home networks in Spain, likely the same ISP (both public IPs in
79.116.x.x). Node A is Linux, node B is Windows. Mobile tests used a phone
hotspot (4G) on node B's side. Relay: the public n0 relay
`euc1-1.relay.n0.iroh.link`.

## Results

| Test | What | Result |
|---|---|---|
| A | Windows dials Linux | Relay after 140 ms, then direct before the first ping. RTT ~5 ms |
| B | Linux dials Windows | Direct after ~1 s. RTT ~13 ms median, jumping between ~4 and ~15–20 ms |
| C1 | Dialer switches Wi-Fi↔4G, 7 times | 0 of 300 pings lost. Each switch stalls one ping for 1.6–3.8 s. On 4G: relay only, ~110 ms (peaks to 650) |
| C2 | Listener switches Wi-Fi↔4G, 3 times | 0 of 226 pings lost (log cut at 226). Stall 1.7–2.3 s. On 4G: relay only |
| D | Dial a key with no node | Fails at address lookup after ~3.7 s |
| Extra | Right address, wrong key (local) | TLS handshake rejected: invalid peer certificate |

## Key findings

- Home-to-home NAT was punched almost at once, in both directions.
- Mobile NAT was never punched. iroh warned "IPv4 address detected by QAD
  varies by destination", which is consistent with symmetric NAT. A node on 4G
  depends on a relay for the whole connection.
- A connection survives a network change on either side; the relay acts as the
  anchor. The cost is a 2–4 s stall.
- The relay path between two nodes in Spain goes through a relay in central
  Europe: ~100 ms or more, against ~5 ms direct.
- Address lookup depends on n0 servers (pkarr and DNS). Publishing failed
  during network switches.
- Hypothesis: the higher RTT when Windows is the responder (test B) comes from
  Wi-Fi power saving. Not verified.

## Next steps

- Run our own relay closer to the users (task 0.6).
- Phase 1: identity — root key and device certificates.
- Phase 1b: address lookup through the Mainline DHT instead of n0.
