# Android WebSocket bridge implementation

This is the implementation handover for Vennel G3/G4. The wire and authority
contract remains `vennel/docs/gate/2026-09-10-g3-g4-integration-contracts.md`.

## Crate boundary

`link-websocket` owns an HTTP/1.1 WebSocket upgrade over a
`link_endpoint::Stream`. Its public opener takes a `Session` and a virtual URL.
It accepts only canonical `ws://<52-character node id>/events` and
`ws://<52-character node id>/drops`, requires that host to equal `Session::peer()`, and passes the already-open Link stream to
`tokio_tungstenite::client_async`; it never resolves the virtual host through
DNS. `/events` carries circle events; `/drops` carries the node’s quiet-message
wrap tier. The product still owns consent and subscription routing; allowing
the second path does not merge the two relay protocols or grant room access.

Bounded HTTP timeout errors identify connection, HTTP stream setup, response
headers or response body using static labels. They expose no peer, route,
URL, authentication or payload. All HTTP phases share the original request
time budget.

The socket driver owns the WebSocket and exposes a synchronous, cloneable send
handle plus one asynchronous inbound receiver. The outbound command channel is
bounded at 64 text frames. Text over the relay frame limit, binary input,
queue overflow and protocol failure close the driver once with a bounded
reason. The driver answers ping, ignores pong, echoes close and emits one
terminal close notification. Dropping every handle closes the Link stream.

`link-ffi` is a `cdylib`, `staticlib` and Rust library using UniFFI library
mode. It owns one multi-thread Tokio runtime and one app-wide `Endpoint`.
Generated Kotlin uses package `dev.forgesworn.link.ffi`. Run
`scripts/build-android-bundle.sh` from a clean Link checkout to create the
KithMoot hand-off: stripped API-26 arm64-v8a and x86_64 libraries, generated
Kotlin, and a SHA-256 manifest naming the exact source commit. The script sets
its own Rust flags to map build paths to fixed names, refuses a caller's
`RUSTFLAGS`, and stops if any bundle file names the builder's home folder or
checkout. The Android
bundle workflow uploads this directory as `link-ffi-android-<commit>` and
records the immutable artifact digest in its job summary. KithMoot must pin
both that commit and digest before extracting it into its generated build
directory.

## FFI surface

The records passed to `LinkEngine.start` are:

- `LinkConfig`: 32-byte transport seed, owner-approved relay URLs, direct-path
  consent and a list of routes;
- `LinkRoute`: opaque product `route_id`, verified card bytes, 32-byte paired
  route secret, retained card serial and the time that card was accepted;
- `LinkPairingBundle`: route id, server card, the QR's 16 raw pairing-secret
  bytes and its absolute expiry. The pairing secret is zeroised after Link
  registers the bounded provisional route and is never retained;
- `LinkHttpRequest`: installed route id, method, an allowlisted path, one
  Nostr authorization value (empty for witness routes) and exact body bytes;
- `LinkHttpResponse`: numeric status, exact bounded body (empty for a VMLS or
  witness refusal that has none), `witness_refused` (`witnessRefused` in the
  browser) and the Link path that carried it; and
- `LinkPath`: status, route name and any public socket address already present
  in Link's `PathReport`; it contains no rendezvous material.

The object surface is:

```text
LinkEngine.start(config)
LinkEngine.pair_route(bundle) -> LinkRoute
LinkEngine.open_socket(virtual_url, route_id, listener) -> LinkSocket
LinkEngine.request_json(request) -> LinkHttpResponse
LinkEngine.upsert_route(route)
LinkEngine.remove_route(route_id)
LinkEngine.reannounce()
LinkEngine.stop()

LinkSocket.send_text(text)
LinkSocket.disconnect()
LinkSocket.path() -> LinkPath

LinkSocketListener.on_open()
LinkSocketListener.on_text(text)
LinkSocketListener.on_closed(reason)
```

`start` re-verifies every persisted card's signature, expected node and exact
recorded serial at the retained acceptance time, without treating that same
persisted identity pin as a new arrival. The card's advertisement expiry does
not revoke an enrolled route. A live `upsert_route` requires a strictly greater
serial than the route already holds. Start always supplies
`Some(paired_routes)`, including an empty map, so later route additions remain
in tag mode. It zeroises decoded route material after ownership passes to Link.

Before pairing or restoring a route, pass the approved Link relay destinations
in `LinkConfig.relay_urls`. The card can select a configured relay. Supply
the updated approved list on engine start when the user's relay settings
change. Retained cards and paired route secrets can be loaded as before.

`pair_route` verifies and pins the QR's server card, opens Link's one-stream
provisional session, sends the caller's signed card to `PUT /events/route`,
checks the returned server card against the same node, derives the shared TLS
exporter route and closes the provisional session only after reading the whole
bounded response. It installs the route in the live `TagBook` and returns the
exact `LinkRoute` Kotlin must commit to its encrypted vault. Retrying the same
route may replace its exporter while retaining the same server card serial.
`upsert_route` validates before replacing the route and updates the endpoint's
`TagBook`; `remove_route` removes the tag first, closes that route's cached
session and then drops the record. Kotlin persists encrypted route state; Link
never writes it.

`request_json` opens HTTP/1.1 on a stream of the installed route's cached Link
session. Kotlin cannot supply a host, network URL or content type: Link writes
the pinned peer node id as `Host`, takes `Content-Type` from the allowlist,
never follows redirects and returns ordinary refusal statuses to the caller.
The path is capped at 2,048 bytes and authorization at 48 KiB. The allowlist
is exact; anything else is refused before a dial:

| Method and path | Body | Authorization | Reply |
| --- | --- | --- | --- |
| `POST`, `PUT` `/cadence/v1/…` | JSON, 256 KiB | Nostr | JSON, 256 KiB |
| `PUT /vmls/v1/mailboxes/{id}/records` | octets, 1,048,620 B | Nostr | JSON, 256 KiB |
| `POST /vmls/v1/fetch` | JSON, 128 KiB | Nostr | JSON, 2 MiB |
| `POST /vmls/v1/ack` | JSON, 128 KiB | Nostr | JSON, 256 KiB |
| `PUT /vmls/v1/packages/{id}` | JSON, 128 KiB | Nostr | JSON, 256 KiB |
| `DELETE /vmls/v1/packages/{id}` | none | Nostr | JSON, 256 KiB |
| `PUT /vmls/v1/slots/{id}/{attempt}` | octets, 1,048,620 B | Nostr | JSON, 256 KiB |
| `POST /vmls/v1/slots/{id}/{attempt}/status` | JSON, 128 KiB | Nostr | JSON, 256 KiB |
| `GET /vmls/v1/capabilities` | none | Nostr | JSON, 256 KiB |
| `POST /vmls-witness/v1/read`, `/advance` | octets, 256 B | none | 170-byte receipt on 200, 409 or 410 |

`{id}` is 64 lower-case hex digits and `{attempt}` a canonical decimal `u32`,
as Bothy parses them. `witness_refused` is true only for a witness-route 403 whose response carries
`vmls-witness: refused` (Bothy's deliberate refusal; header name
case-insensitive, value exactly `refused`, one header only, nothing trimmed
beyond the HTTP parser's own optional whitespace). Any other 403, a wrong
value, or the header on another route leaves it false, meaning "unavailable".
No general header map is exposed. A VMLS or witness refusal with no body (a box without
VMLS answers a bare 404) returns its status and an empty body; a success
must carry its typed body. Cadence replies are JSON whatever their status. One 30-second deadline covers a first dial, request,
response head and response body. Debug output reports body sizes and redacts
both authorization and body bytes.

## Session manager

Each route owns an async dial lock and an optional cached `Arc<Session>`.
Simultaneous socket opens for one peer therefore share one dial and one
session, while unrelated peers may dial concurrently. Every WebSocket opens a
new application stream on that session. A stream failure or superseded session
closes every dependent socket once, clears the cached session by generation,
and returns control to KithMoot's existing `RelayPool` reconnect loop. The
bridge never reconnects a product socket itself.

The listener receives `on_open` only after the WebSocket 101 response. NIP-42
application readiness remains KithMoot's next slice, so physical open cannot be
treated as an authenticated relay there.

`disconnect` closes the application stream. The exported method deliberately
does not use the name `close`: generated Kotlin reserves `close()` for
`AutoCloseable` disposal of the native object, and the two methods would have
identical JVM signatures.

## Proof

The implementation is finished when tests prove:

1. the virtual host is not resolved and must equal the pinned session peer;
2. two sockets to one route use one session and separate streams;
3. simultaneous opens coalesce one dial;
4. bounded text crosses a real Link loopback and WebSocket server both ways;
5. binary, oversize, overflow and remote close produce one terminal callback;
6. session supersession closes every dependent socket and permits a later
   fresh dial;
7. route removal zeroises/removes rendezvous material and blocks later opens;
8. UniFFI bindings generate, JVM callback tests pass, and
   `aarch64-linux-android` builds;
9. the existing macOS, Ubuntu and Windows workspace checks remain green.
10. provisional route enrolment and same-capability retry produce exporter
    secrets that agree at both ends, and the retry replaces the live route.
11. bounded cadence JSON crosses a real paired Link session with exact method,
    path, pinned host, authorization and body bytes; a second request reuses
    that session, JSON refusal bodies return intact, a witness read carries
    octets and no authorization and returns its receipt, a capabilities `GET`
    carries no body or content type and returns a bare 404's status, and a
    stalled response reaches the fixed deadline.
