# ForgeSworn Link

Connect paired devices across NATs with authenticated QUIC. Apps can exchange
messages, files or replicated data over a WebSocket relay they choose. Direct
paths are opt-in.

**Needs:** Rust 1.94.1, built from a checkout. Internet or a LAN with a WebSocket relay you choose or run; direct paths are opt-in. No money.

The transport uses upstream `quinn` and `rustls`. Relays in tag mode route
by pair-scoped tags and receive no node ID. Bothy uses Link to mirror and
repair between machines. Link is the planned lane for a Tor-less Wildbloom
node, which today mirrors over Tor or HTTPS.

## Get started

With the repository's Rust 1.94.1 toolchain, run a paired echo locally.

```sh
git clone https://github.com/forgesworn/forgesworn-link.git
cd forgesworn-link/examples/paired-echo
cargo run --locked
```

The starter runs both peers and the WSS relay on loopback and prints
`Verified echo: hello, Link! (path=relayed)` once the reply matches.

- [Embed Link in a Rust app](examples/paired-echo/README.md) with a copyable starter and a pinned Cargo dependency.
- [Use a saved pairing across restarts](examples/paired-files/README.md) with a copyable two-machine Rust file-transfer app.
- [Send a file between machines](docs/paired-quickstart.md) over your own relay.
- [Build the browser package](scripts/build-link-web.sh) or [use the Android bridge](docs/ANDROID-BRIDGE.md) for browser or Kotlin clients.
- [Find other ForgeSworn libraries and tools](https://forgesworn.dev/llms.txt) by task and runtime.

## How Link works

We own the small contract that matters -- how a node identifies itself, how two
nodes discover a route, how they attempt a direct connection, how they fall back
to a relay, and how a transport plugs into the same Blossom store -- and nothing
beneath the socket.  Every cryptographic primitive, the TLS stack and the QUIC
stack come from standard, independently maintained crates: `quinn`, `rustls`,
`ed25519-dalek`, `sha2`, `hkdf`, `tokio`, `tokio-tungstenite`.  Licensed MIT.

The design is the Phase 0 specification: the `FSL-CARD-1` address card, the
WebSocket relay and UDP reflector, the path socket with its synthetic addressing
and session-keyed probes, the single TLS identity rule, and the narrow `Endpoint` /
`Session` / `Stream` surface.  `link-blossom` adds a hash-addressed blob-fetch
protocol over that surface and an optional `shelter-kit` `BlobFetcher` adapter,
so a storage node mirrors and repairs over the lane through the same interface
it uses for Tor and HTTPS.

## Endpoint configuration

`EndpointConfig::new` starts with an empty tag book and a relay-only path.
Supply owner-approved `RelaySpec` entries in `relays`. The endpoint can idle
until the application adds a paired route or a first-contact registration.
Enable `allow_direct` with consent to advertise UDP candidates and attempt
direct connections. In relay-only mode the native endpoint binds no UDP socket
and leaves any configured reflector unused.

With direct UDP enabled, Link leaves detected VPN and overlay interface
addresses out of automatically generated card hints and session candidates.
Ordinary LAN addresses, including IPv6 unique local addresses, remain
eligible. Set `EndpointConfig::allow_overlay_candidates` for intentional
peering over an overlay. The diagnostic CLI exposes the same opt-in as
`--allow-overlay-candidates` alongside `--allow-direct`.

When a card advertises relays, at least one destination must match the
configured scheme, host, effective port and path. Link uses the matching
owner-supplied relay specs, including their TLS settings and failover order.
A card without relay hints uses the configured home relays.

For DNS outage recovery, put a reachable `wss://` relay addressed by IP after
the hostname relay in the native Rust `relays` list. Verify a self-signed relay
with the owner's certificate fingerprint using `RelaySpec::pinned`. Both peers
must approve the same backup, and their signed cards must include it if the
cards list relays. Fresh sessions start through a relay even with direct UDP
enabled. A peer with a live primary socket can stay on that relay during a
DNS outage. Put the same IP relay first on both peers when either must be
able to restart independently of DNS.
[DNS outage drill](acceptance/2026-11-27-dns-failover.md)

Operators can require a grant at a tag-mode relay. Rust clients bind the
grant to the approved relay using `RelaySpec::with_admission_key`. The paired
files starter reads a key file supplied by the operator.
[Private relay setup](docs/relay-admission.md)

The Android and browser engines receive these approved destinations through
`LinkConfig.relay_urls` and `relayUrls` respectively. An integration that
previously relied on signed card hints must pass the user's approved relay
settings before adopting this build. Its retained cards and route secrets
can be loaded with those settings.

Native Rust callers can require a SOCKS5 or Tor proxy with
`EndpointConfig::proxy_required`. The proxy resolves relay hostnames, and
each connection keeps the configured relay's TLS verification. A proxy
failure leaves Link retrying through the required proxy.
[Native proxy routing](docs/native-proxy-routing.md)

For the original Phase 0 identity relay protocol, select
`EndpointConfig::legacy_identity`. This exposes the transport node ID to the
relay. The Rust configuration also supports explicit
`allow_unconfigured_relays` for operators who trust peer cards to select
additional destinations.

## Status

The Phase 0 contract passed on loopback and on the open internet.  The
real-network acceptance records are in [`acceptance/`](acceptance/): direct-path
upgrades from a home NAT, from a venue NAT and from a commercial VPN egress to a
public host, a direct LAN path, relay-only by choice, relay failover killed
mid-transfer and recovered on the second relay in 258 ms (27 Aug) and 239 ms
(30 Aug), a UDP-blocked network falling back to the relay, a same-key reconnect
with no stall, flat memory across a four-times-larger transfer, and zero
plaintext in two captures of a deliberately unencrypted relay hop.  What is still not proven
is listed under [What this does NOT prove](#what-this-does-not-prove).

The [November native transport record](acceptance/2026-11-25-native-transport.md)
covers relay throughput with a paired roster, shaped direct UDP, path
recovery and proxy-required verification.
The [Iroh recovery comparison](acceptance/iroh-recovery/README.md) runs the
same shaped direct-path outage against Link and Iroh.
The [native Link and Iroh comparison](acceptance/2026-11-26-iroh-native.md)
measures fresh relay connections, direct and relayed goodput, and CPU per GiB.
The [direct UDP profile and Pi 5 results](acceptance/2026-11-26-direct-udp.md)
measure Linux receive-buffer drops and direct performance on physical hardware.
The [batched UDP comparison](acceptance/2026-11-26-batched-udp.md)
records send and receive batching, peer proofs and relay recovery on the Pi 5.
The [private relay LAN trial](acceptance/2026-11-26-private-relay-lan.md)
covers saved pairing, live revocation and relay shutdown between a Mac and
a Raspberry Pi.

## Crates

| Crate | What it holds |
| --- | --- |
| `link-core` | Node identity and base32 node IDs, `FSL-CARD-1` encode and verify, SPKI helpers, the synthetic IPv6 address, relay-auth signing, the session-keyed probe codec, relay frame codec, the rustls verifiers that carry the one identity rule, the `PathStatus` and `PathReport` types |
| `link-relay` | The `link-relay` binary: bounded WebSocket datagram relay plus the stateless UDP reflector |
| `link-endpoint` | `Endpoint`, `Session`, `Stream`, the path socket implementing quinn's `AsyncUdpSocket`, candidate exchange on the control stream, session-keyed UDP probing, and the state machine with its recorded transition history |
| `link-blossom` | The hash-addressed blob-fetch protocol over a `Session` stream, a transport-neutral `BlobSource` serving trait, and an optional `LinkFetcher` (behind the `shelter-kit` feature) implementing `shelter_kit::BlobFetcher` for mirror and repair |
| `link-spike` | Paired file-transfer demo and Phase 0 diagnostic commands |

## Try a paired file transfer

The [paired quickstart](docs/paired-quickstart.md) connects two machines
through a relay you choose. Run the receiver, share its one-use invite and
send a file. Both endpoints report the verified SHA-256, and the guide
includes a local check of what the relay can see.

How these crates relate to Bothy Node, KithMoot, Shelter Kit, Wildbloom Node and Link relays: [`docs/ECOSYSTEM.md`](docs/ECOSYSTEM.md).

## Running the loopback demo

This Phase 0 example uses legacy identity routing. Use the paired
quickstart above for pair-scoped relay tags.

Build first:

```sh
cargo build --release
```

Start a relay.  Plain `ws://` is only allowed with `--insecure-ws`, and only
makes sense on loopback:

```sh
./target/release/link-relay \
  --ws-bind 127.0.0.1:9701 --udp-bind 127.0.0.1:9702 \
  --host 127.0.0.1 --insecure-ws
```

Mint two transport keys.  The seed files are written with owner-only
permissions and are ignored by git:

```sh
./target/release/link-spike keygen --out a.key
./target/release/link-spike keygen --out b.key
```

Serve on one key. The spike uses Phase 0 identity routing and prints the
signed card for the sending peer.

```sh
./target/release/link-spike serve \
  --legacy-identity --allow-direct \
  --key-file b.key \
  --relay ws://127.0.0.1:9701/link \
  --reflector 127.0.0.1:9702 \
  --bind 127.0.0.1:0 --sessions 1
```

Send from the other key with the `card_b64` value the server printed.

```sh
./target/release/link-spike send \
  --legacy-identity --allow-direct \
  --key-file a.key \
  --relay ws://127.0.0.1:9701/link \
  --reflector 127.0.0.1:9702 \
  --bind 127.0.0.1:0 \
  --card <card_b64> --mib 256 --settle 0
```

Both sides print a `PathReport` as JSON on every transition and a final report
with the SHA-256 of the payload.  `--settle N` holds the session on the relay
for N seconds before the first probing round, which is how you watch a transfer
run over the relay and then upgrade. Omit `--allow-direct` on either side
for relay-only transfer.

To watch relay failover, start a second relay and pass `--relay` twice in the
same order on both sides, then kill the first relay mid-transfer.

Useful flags on `link-relay`: `--bytes-per-second` for the operator's per-session
budget, `--max-sessions`, `--sessions-per-source` (default 16; a tag session
presents no identity, so this is what stops one address holding every slot),
`--reflector-per-second`.  Without `--insecure-ws` the
relay generates a self-signed leaf and prints its SHA-256; a client then needs
`--relay-cert-sha256 <hex>` or, for development only, `--relay-insecure-tls`.
A relay behind an ordinary WebPKI certificate needs neither: the client
verifies it against the bundled Mozilla roots.

## Tests

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

`link-core`'s tests load the frozen JSON in `vectors/` and are the contract:
every `card-valid` entry accepts and re-encodes byte-identically, every
`card-hostile` entry rejects with exactly the rule number it states, and the
SPKI, synthetic address, relay-auth and probe fixtures match byte for byte.

`link-endpoint`'s loopback tests assert on each session's recorded transition
history rather than on a status caught in flight, and the relay-loss test kills
the relay at a point tied to delivered bytes rather than to a wall clock.  They
run a relay and two endpoints in one process and cover: a relayed 8 MiB transfer then a proved upgrade to `Direct` and
another 8 MiB; a declined-direct pair that stays `Relayed`; relay loss with two
relays configured; peak RSS between an 8 MiB and a 64 MiB transfer; and junk
plus forged probes arriving from unproven addresses.

## Recorded loopback runs

One macOS host, `rustc 1.94.1`, debug build for the tests and release for the
demo.  These are the only runs behind any claim in this repository.

| What | Result |
| --- | --- |
| Relayed 8 MiB, then proved upgrade, then direct 8 MiB | Both digests matched; `Relayed` for the first transfer with `direct: null`, `Direct` with the proved address for the second |
| Both sides prove independently | Each side reached `Direct` naming the other side's real UDP address |
| Owner declined direct paths | Stayed `Relayed`, 8 MiB moved, nothing was ever proved on either side |
| Relay loss with two relays | The first relay is killed once the peer has taken delivery of exactly 2 MiB of a 32 MiB transfer, so the kill is tied to progress rather than a wall clock.  Recorded history: `rendezvous (connect) -> relayed (QUIC handshake over relay ok) -> reconnecting (relay session lost) -> relayed (new relay welcome after 32 ms)`.  The in-flight transfer **continued to completion** and its digest matched |
| Peak RSS, 8 MiB then 64 MiB in one process | 15,400,960 bytes then 17,235,968 bytes, growth 1,835,008 bytes, roughly 1.75 MiB for an eightfold larger transfer |
| Release CLI, 256 MiB over a proved direct path | 7.1 s, digests matched on both sides |
| Relay counters, 64 MiB relayed transfer | 58,259 frames in, 78,133,920 bytes, 584 dropped by the relay's 64-frame outbound bound; QUIC recovered all of them |
| MTU 1452 against 1350, release CLI, 256 MiB direct, five runs each (F11 of the 30 Aug review) | 1452: 181.6 MiB/s mean (1.39-1.44 s); 1350: 173.4 MiB/s mean (1.43-1.52 s).  About 5% on loopback, and getting it means raising the relay frame bound too, with no path MTU discovery to protect a sub-1500 path.  Kept at 1350 |
| Same key reconnecting, release CLI, 256 MiB, three `send` runs against one server | Before the supersede rule: 1.5 s, 22.5 s, 22.5 s.  After: all three under 3 s |
| Flake hunt | Five concurrent runs of the whole suite: 5 of 5 passed.  Three serial runs with `--test-threads=1`: 3 of 3 passed.  Before the two defects above were fixed, the same five concurrent runs gave 0 of 5 |

## Running this on real machines

Nothing above tells you anything about a network.  To get the Phase 0
acceptance record of spec section 7, a person has to do the following by hand.

1. **Put the relay on a public host.**  Give it a DNS name and a real
   certificate, drop `--insecure-ws`, and open the WebSocket port and the
   reflector UDP port.  Pass `--host <that name>` so relay auth is bound to the
   name the clients dial.  Set `--bytes-per-second` and `--max-sessions` to
   whatever the box can carry, then leave them there for every run.
2. **Cross-compile or build on each machine.**  `cargo build --release` on each
   of the two desktops.  Nothing in the workspace is macOS specific, but no
   Windows or Linux run has happened, so expect to fix something.
3. **Mint one key per device with `keygen --out`,** and keep the seed files.  A
   new key is a new node ID and a new card.
4. **Run the matrix, one row at a time,** recording each outcome separately and
   never inferring one from another: home NAT to home NAT, home NAT to carrier
   CGNAT, VPN egress, a network with UDP blocked outbound, and a LAN pair.  For
   each, run `serve` on one side and `send --mib 256` on the other with
   `--legacy-identity`. Pass `--allow-direct` on both sides for the direct
   trials. Save both sides' JSON output and read the actual path from the
   `status` field.
5. **Force the relay-only row** by omitting `--allow-direct` on one side. It must
   succeed, and both reports must say `relayed`.
6. **Force the failover row** by configuring two relays in the same order on
   both sides and killing the first mid-transfer.
7. **Capture on the relay host** while a transfer runs, and confirm the payload
   frames are opaque.  That capture is a Phase 0 go condition and this
   repository has none.
8. **Android.** `scripts/build-android-bundle.sh` creates an API-26 JNI hand-off
   for arm64-v8a and x86_64, generated Kotlin and a SHA-256 manifest. CI uploads
   the directory as an immutable artifact named for the exact Link commit. This
   proves native compilation and binding generation only. Whether a background
   service keeps the WebSocket session alive across doze, what the carrier does
   to a long-lived outbound WSS connection, and whether the direct path survives
   a Wi-Fi to mobile handover still require recorded device runs. The endpoint
   polls the interface set every five seconds and, on a change, re-queries the
   reflector, re-announces its candidates and starts a probing round
   (`EndpointConfig.net_poll`); a service with a `ConnectivityManager` callback
   should call `Session::reannounce` from it and set the poll to zero.

Record every row against the table in spec section 7 and treat any missing row
as a no-go, not as a pass.

## What this does NOT prove

The relay endpoint keeps reconnecting after the sixty-second session retry
budget expires. Existing transfers remain failed; a later explicit operation
can use the recovered relay without restarting the endpoint. Closing the
endpoint cancels its relay drivers, including pending handshakes and backoff.
`tests/relay_restart.rs` exercises a real relay restart after that deadline,
exact peer bytes after recovery, stalled-handshake failover and cancellation.
This is source/loopback evidence for the Android observation in issue #37;
the phone's own relay-restart acceptance still needs a recorded device run.

The `acceptance/` runs cover a home NAT, a venue NAT, a commercial VPN egress,
a LAN pair, a UDP-blocked host, a same-key reconnect and a mid-transfer relay
failover, across macOS and Linux; the 30 August record re-ran the public-host
rows on the current design (session-keyed probes, relay hints, raw public
keys, one session per peer) and added the venue-NAT and reconnect rows.  They
do not cover:

- **Two hostile NATs at once.**  Every direct path proved so far is either
  inside one home LAN or to a host with a public address.  A direct hole-punch
  between two carrier-grade or otherwise hostile NATs has not been run.
- **Carrier-grade NAT from a phone.**  The runs used a laptop and a Linux box
  on home broadband, not a handset on a mobile network.
- **Windows.**  Recorded runs are macOS and Linux.
- **Android background operation, battery or radio behaviour.** The native
  bundle is built in CI, but no physical handset has proved doze, carrier or
  handover behaviour.
- **The relay under sustained multi-tenant load** or deliberate abuse.  The
  capture that showed zero plaintext was a single transfer, not a loaded relay.
- **A full security review.**  The identity rule is driven through full
  TLS 1.3 handshakes, honest and hostile (`crates/link-core/tests/tls_handshake.rs`),
  but nobody outside the project has reviewed it.
- **The VPN-default-route LAN row, re-run.**  That row fell back to the relay
  because only the address on the default route was offered as a candidate,
  so the LAN address that would have worked never reached the peer.  Every
  interface of the socket's family is offered now (`local_addresses`,
  loopback last, at most eight), and the row has not been re-run on a real
  VPN since; the 30 August run had no VPN and no LAN peer to hand.

## Deviations from the spec

The spec will be corrected from these findings.  Nothing below was done for
convenience alone.

1. **`PathReport.relay` is a `String`, not a `Url`.**  Pulling in a URL crate
   for a spike was not worth it.  The relay client parses `ws://` and `wss://`
   authorities itself.

2. **`PathReport` carries a `cause`.**  Spec 5 lists `status`, `relay`,
   `direct` and `since`.  Spec 4.3 requires every transition to be logged with
   its cause, so the cause is kept on the report as well; otherwise an operator
   reading a report cannot tell `Relayed` after `direct_failed` from `Relayed`
   because the owner declined.

3. **`PathStatus` has an `Idle` variant.**  Spec 4.3 names `Idle` in the state
   machine but spec 5 omits it from the enum.

4. **Which host is signed for relay auth.**  Spec 3.1 says "the lowercase host
   the node believes it connected to" without saying whether the port is part
   of it.  This implementation signs the host only, with no port, and the relay
   verifies against its configured `--host` list rather than the WebSocket
   `Host` header, because a header the client controls proves nothing about
   which relay it reached.

5. **Relay hint length, now closed.**  An earlier draft of 2.3 rule 3 did not
   enumerate the 1 to 255 byte bound that 2.2 states for a relay hint value, so
   the first cut of `Card::verify` did not enforce it.  Rule 3 now names the
   bound, `Card::verify` checks it during hint parsing, and the frozen vectors
   cover both ends with `r3-relay-hint-empty` and `r3-relay-hint-too-long`.  No
   deviation remains here; it is recorded because it changed the spec.

6. **Both sides must probe before either can use a direct path.**  Spec 4.1
   drops "a datagram from an unproven address", and spec 4.2 only makes an
   address proved when a pong for a nonce *this side* issued arrives.
   Together those mean a peer that answers pings but never sends its own will
   drop every direct datagram the other side sends it.  The implementation
   therefore probes back, rate-limited to one ping per address per second,
   whenever a valid ping arrives from an address it has no fresh proof
   for.  The spec should say this explicitly, or say that a verified inbound
   ping is itself sufficient to accept traffic from that address.

7. **The status follows the socket, not the other way round.**  A session in
   `Relayed` that acquires a fresh proof transitions straight to `Direct`
   without passing through `Probing`, because the path socket starts sending
   direct the moment a fresh proof exists.  The alternative would let a report
   say `Relayed` while bytes went direct, which spec 5 forbids.

8. **`EndpointConfig.probe_delay`, `Session::request_direct()` and
   `Session::history()` are additions.**  The delay holds a session on the relay
   before the first probing round; `request_direct` asks for a round now rather
   than after the 30 second cooldown; `history()` returns every transition the
   session has made, oldest first, bounded at 256 entries.  Spec 4.3 requires
   every transition to be logged with its cause, and a log line is not readable
   by the process that needs to act on it: a state such as `Reconnecting` can
   last 32 ms, so anything that samples `path()` will miss it.  The spec should
   say that the transition record is part of the interface, not only of the log.

9. **Client-side relay TLS, now closed.**  The spike originally shipped no root
   store and pinned a `wss://` relay by the SHA-256 of its DER leaf.  A relay
   behind an ordinary WebPKI certificate is now verified against the bundled
   Mozilla roots with no pin at all, which is the deployed default; the pin
   remains for a relay that has no WebPKI name, and the unchecked mode remains
   for development only.  The platform trust store is the planned upgrade when
   Android system roots and revocation matter.

10. **`Failed(Timeout)` is reachable from QUIC, not only from the relay.**
    Spec 4.3 only produces `Failed(relay)` and `Failed(identity)`, yet spec 5
    defines a `Timeout` reason.  A QUIC idle timeout maps to it here.

11. **Backpressure rather than loss when the relay queue is full.**  Spec 3.1
    bounds the relay's own outbound queue at 64 frames and says a full queue is
    loss.  The *client's* queue is not specified.  Reporting loss upward from a
    full client queue collapsed throughput, so `try_send` returns `WouldBlock`
    while a relay session is up and the `UdpPoller` wakes quinn when the queue
    drains below half.  When no relay session is up, the datagram is dropped as
    loss, so a reconnect can never deadlock the QUIC driver.

12. **The dialler applies the owner's relay policy.** The dialler selects
    configured destinations matching the peer's card hints (`0x01`) by default.
    The owner can explicitly allow unconfigured hints for Phase 0 interoperability.
    The accepting side answers on the relay the dialler used. The home relay
    serves peers advertising no relay. Per-peer drivers are bounded at sixteen.
13. **Raw public keys, not certificates.**  The spike presented a self-signed
    X.509 leaf whose SPKI was the node key and ignored everything else in it.
    The endpoint now presents the SPKI itself (RFC 7250, 44 bytes), which is
    the same rule with nothing to ignore, needs no certificate generation per
    connection, and drops `rcgen` and `x509-parser` from the identity path.
    Any other key, or an X.509 certificate, fails closed.

14. **A newer session from the same node supersedes the old one.**  Path state
    is kept per peer, and a session that reconnected within the idle window
    used to inherit the old session's direct proof, which pointed at the old
    process's socket.  The slot is now taken at dial or accept time, before
    the handshake: the old session fails once with `superseded` and is closed,
    and the new session starts with clean path state.  `FailReason` gains
    `Superseded`.

15. **An active direct transfer can fall back before its address proof
    expires.** In addition to the two messages in spec 4.2, an endpoint with
    direct paths enabled sends control kind `0x03` with body `0x00` to
    advertise early fallback. Once both ends support it, a pause in QUIC
    acknowledgements after transmitting stream data prompts up to two small,
    encrypted QUIC datagrams on the current direct path. If no authenticated
    ACK arrives within the RTT-scaled budget and the approved relay is up,
    the sender switches to the relay and sends `0x03` with body `0x01`
    on the same authenticated control stream. The receiver can move to the
    relay without waiting on its own idle proof. Older peers ignore the
    control extension and use the spec 4.3 proof expiry.

## Defects the spike found in itself

Both were invisible in a quiet single run and showed up only when five copies of
the suite ran at once.  Both are spec lessons, not only code fixes.

1. **The control stream was "first" only by luck.**  Spec 4.2 says candidates
   travel on "the first stream each side opens".  The first implementation
   opened it from a spawned task, so under load an application stream could win
   the race for the lower QUIC stream ID.  The peer then routed the application
   stream into the control reader, read the payload's length prefix as a control
   frame, gave up and dropped the receive half, and the sender saw
   `sending stopped by peer: error 0` part way through an 8 MiB transfer.  The
   fix is to open the control stream inside session setup and await it before
   the session is handed to the application, so no application stream can
   precede it.  **The spec should say the control stream must be opened before
   the session is usable**, because "the first stream each side opens" is a
   property an implementation has to enforce, not one it gets for free.

2. **A relay failover faster than the state machine's tick was never recorded.**
   The state machine sampled relay status on a 100 ms tick.  A failover on
   loopback completes in about 32 ms, so `Relayed -> Reconnecting -> Relayed`
   happened on the wire and in the relay logs while the session's own status
   never left `Relayed`.  Spec 4.3 requires that transition to be recorded, and
   an implementation that samples cannot honour that.  The relay client now
   publishes every distinct status on an ordered broadcast queue and the state
   machine consumes it as an event stream; only the direct-path timers are still
   driven by the tick.  **The spec should say the relay transition is observed,
   not polled.**

3. **Per-peer path state outlived the session that built it.**  Running the
   release CLI three times with the *same* key against one serving endpoint
   took 1.5 s, 22.5 s and 22.5 s for 256 MiB: the second and third `send`
   inherited the first session's direct proof on the server, which pointed
   at the first process's closed socket, and the server's replies went there
   until the proof aged out.  With the first process still alive it was worse:
   the handshake never completed.  The tests never saw it because every test
   minted a fresh key per endpoint.  **The rule is now in the spec: one
   session per peer, newest wins, and the slot is taken before the
   handshake.**  Lesson: run the binary with the keys a real deployment would
   reuse, not the keys a test finds convenient.

## Open problems

- **Inbound queue overflow is silent.**  The path socket's inbound queue is 512
  datagrams; a full queue drops, which QUIC treats as loss.  There is no counter
  for it, so a saturated receiver looks like a lossy network.
