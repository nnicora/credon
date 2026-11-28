# credon/v1 — the wire API

credon hands a caller the credential of a **profile**: the current version of a password a KMS keeps and rotates, and,
during a rotation's overlap, the previous one, each with the login it is for. This document is the protocol, byte by
byte; package `wire` implements it and the conformance vectors (`spec/vectors/credon-conformance-v1.json`) hold every
layout to exact bytes.

## Transport

One RPC, `credon.v1.CredentialService/GetCredential` ([proto/v1/credon.proto](../proto/v1/credon.proto)), served:

- on a **unix socket**, as gRPC (HTTP/2, which credon tells by the connection preface) and as the JSON API (HTTP/1.1,
  `POST /v1/credential/{profile}`, protobuf JSON bodies);
- on a **mutual-TLS network port**, TLS 1.2 or later, ALPN `h2` for gRPC and `http/1.1` for the JSON API.

A request with a field credon does not have is refused (`INVALID_ARGUMENT`). A client ignores a field of an answer it
does not have: every field it reads is covered by the answer's signature.

## Who may ask

A request is authorized in this order, and every refusal of the first three is the same `PERMISSION_DENIED`
(HTTP 403), which names no cause:

1. **The connection's identity** is listed by the profile: on the socket the uid (or gid) the kernel recorded for the
   peer; on the network the one identity of its verified client certificate (a SPIFFE ID, a URI, a DNS name or an
   email). credon refuses an unlisted client certificate in the TLS handshake (a `bad_certificate` alert).
2. **The request key** of the entry that matched — one or two Ed25519 public keys, two while the caller rolls its key
   — verifies `auth.signature` over the request transcript.
3. **Freshness**: `auth.timestamp_ms` is within the server's skew of its clock, and the nonce was never seen by the
   process within that window.
4. **The profile holds a current version**; otherwise `UNAVAILABLE` with `CREDON_NO_CREDENTIAL`.

Every entry has request keys, the socket's too: the signature binds the one-time key the answer is sealed to, so a
party that shares the caller's uid or network identity, or relays its requests, cannot have the credential sealed to a
key of its own.

## Encodings

`lp(x)` is `x`'s length as 4 bytes, big-endian, followed by `x`. `u32(v)` and `u64(v)` are big-endian integers.
Labels:

| label | opens |
| --- | --- |
| `credon/v1\|request` | the request transcript |
| `credon/v1\|response` | the response transcript |
| `credon/v1\|digest` | a digest |
| `credon/v1\|credential` | the HPKE info string |
| `credon/v1\|identity` | an identity fingerprint |

The transcript version is **1**. The operation is `get-credential`.

A **profile name** is 1 to 64 bytes of `a-z`, `0-9`, `.`, `_` and `-`, starting with a letter or a digit.

### Digest

```
Digest(f1, …, fn) = SHA-256( lp("credon/v1|digest") lp(f1) … lp(fn) )
```

### The request

| field | |
| --- | --- |
| `profile` | the profile name |
| `recipient_public_key` | a one-time P-256 public key, uncompressed (65 bytes), new for every request |
| `request_nonce` | 16 random bytes, new for every request |
| `auth.timestamp_ms` | milliseconds since the Unix epoch, when the request was made |
| `auth.signature` | Ed25519 (RFC 8032, pure) by the caller's request key over the request transcript |

```
RequestTranscript = lp("credon/v1|request") lp(u32(1)) lp(profile) lp("get-credential")
                    lp(u64(timestamp_ms)) lp(request_nonce) lp(Digest(recipient_public_key))
```

### The answer

| field | |
| --- | --- |
| `enc` | the HPKE encapsulated key (65 bytes) |
| `sealed_credential` | the credential record, sealed to `recipient_public_key` |
| `identity_public_key` | the deployment's Ed25519 identity public key (32 bytes) |
| `response_signature` | Ed25519 by the identity key over the response transcript |

```
ResponseTranscript = lp("credon/v1|response") lp(u32(1)) lp(profile) lp("get-credential") lp(request_nonce)
                     lp(SHA-256(auth.signature)) lp(Digest(recipient_public_key, enc, sealed_credential))
                     lp(Fingerprint(identity_public_key))
```

### The seal

HPKE (RFC 9180) base mode, DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM, to `recipient_public_key`, with
the info string

```
CredentialInfo(profile) = "credon/v1|credential|" profile lp(u32(1))
```

No profile name holds `|` or a 0x00 byte, so the context string ends where the version's length begins.

### The credential record

```
version byte   0x01
count byte     1 or 2: the current version, then the previous one
per version:   lp(version id) lp(username) lp(value) u64(activeFrom) u64(readableUntil)
padding        0x00 up to the next multiple of 512 bytes
```

Bounds: version id 1 to 64 bytes, username at most 256, value 1 to 4096. `activeFrom` is when the version became
current; `readableUntil`, for the previous version, until when it is served — both Unix milliseconds, 0 for none. A
reader refuses any other layout: another version byte, another count, a field over its bound or past the record, a
padding byte that is not zero, a length that is not a whole number of blocks.

### The fingerprint

```
Fingerprint(identity) = "sha256:" hex( SHA-256( lp("credon/v1|identity") lp(identity) ) )
```

lower-case hex. credon logs its identity's fingerprint at start; `credon keygen identity` prints it.

### Keys

An Ed25519 public key (a request key, the identity key) is refused unless its 32 bytes are the canonical encoding of a
point that is not of small order: `ed25519.Verify` is cofactorless, and a small-order key verifies signatures nobody
made. Key files are PEM: PKCS #8 `PRIVATE KEY`, PKIX `PUBLIC KEY`, one block and nothing else.

## A client's checks, in order

1. Make a new one-time P-256 key pair and a new nonce; sign the request transcript.
2. On the socket, with a server uid configured: the process listening runs as that uid (its kernel peer credentials),
   before anything is sent. On the network: the server's certificate verifies against the configured CA bundle, and
   names the host connected to, or carries the configured URI.
3. The answer's identity key is a usable Ed25519 key, and its fingerprint is a pinned one — or, without a pin, the one
   the client first trusted.
4. `response_signature` verifies over the response transcript of this request.
5. `sealed_credential` is at most the longest record and its tag, and opens with the one-time private key under
   `CredentialInfo(profile)`.
6. The record parses.

Every failure of 2 and 3 is an identity failure (`ErrServerIdentity`), of 4 to 6 a bad answer (`ErrBadResponse`);
neither is asked again.

## Refusals

A refusal is a gRPC status; over HTTP, the gateway's JSON `google.rpc.Status` with the matching HTTP status. credon's
own carry an `ErrorInfo` in the domain `credon.v1` and a `RetryInfo`:

| reason | code | meaning | a client |
| --- | --- | --- | --- |
| `CREDON_NO_CREDENTIAL` | `UNAVAILABLE` | the profile holds no current version | asks again |
| `CREDON_BUSY` | `RESOURCE_EXHAUSTED` | at its limit of requests in flight | asks again |
| `CREDON_STARTING` | `UNAVAILABLE` | the first discovery of every profile has not finished | asks again |

Every other refusal is final: `PERMISSION_DENIED` (above), `INVALID_ARGUMENT` (the request's shape),
`UNIMPLEMENTED` (no such RPC). A client asks again with a new request — a new one-time key, nonce and signature —
after at least the `RetryInfo` delay.

## Conformance kit

`conformance.Run(impl)` holds an implementation to every vector: profile names, digests, both transcripts, Ed25519
signatures over them, fingerprints, info strings, weak keys, records and their refusals, and the opening of a sealed
record. `credontest` plays the impostors a client must refuse: a seal that does not open, a seal under another
profile's info string, an unpadded record, a foreign signature, no signature, a signature over another nonce, and
another identity.
