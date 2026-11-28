# Changelog

Every release of `github.com/nnicora/credon`. The protocol's own versions (the transcript version, the record's
version byte) are in [spec/compatibility.md](spec/compatibility.md).

## Unreleased

The first release: the credential-delivery protocol `credon/v1`, its Go client and its test server.

- **Protocol** (`proto/v1`, package `credon.v1`): `CredentialService.GetCredential` (`POST /v1/credential/{profile}`).
  The request is signed by the caller's Ed25519 request key over the profile, a nonce, the time and the one-time
  P-256 key the answer is sealed to; the answer is the credential record sealed with HPKE (DHKEM(P-256), HKDF-SHA256,
  AES-256-GCM) to that key, signed by credon's Ed25519 identity. Refusals in the domain `credon.v1`:
  `CREDON_NO_CREDENTIAL`, `CREDON_BUSY`, `CREDON_STARTING`.
- **Go client** (`credon`): `New`, `Client.GetCredential`, `Client.Fingerprint`, `Client.Close`; `Credential` (the
  current version and, during a rotation's overlap, the previous one) with `Zero`. Options: the request key
  (`WithRequestKey`, `WithRequestKeyFile`), the identity pin (`WithIdentityFingerprint`, `WithRequiredPins`; trust on
  first use without), the socket's server uid (`WithServerUID`, `WithAnyServer`), mutual TLS (`WithTLSFiles`,
  `WithTLS`, `WithServerURI`), the transport (`WithTransport`: gRPC or the JSON API) and the retries (`WithRetries`,
  `WithRetryDelay`). Errors: `ErrUnavailable`, `ErrNoCredential`, `ErrPermissionDenied`, `ErrServerIdentity`,
  `ErrBadResponse`, `ErrUnsupported`, `ErrInvalidArgument`, `ErrClosed`.
- **Protocol package** (`wire`): the labels, digests, transcripts, the seal, the credential record, the fingerprint,
  the request-key checks and the refusal reasons.
- **Test server** (`credontest`): profiles, credentials, scripted refusals (`FailNext`), refused client certificates,
  and the impostors a client must refuse (`SetMode`).
- **Conformance kit** (`conformance`, `spec/vectors/credon-conformance-v1.json`).
