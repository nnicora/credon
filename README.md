# credon

credon hands a service the credential it logs in with — the login and password for a database or another service —
so the service holds no password of its own. The password is kept and rotated in a KMS; credon follows it and gives
each caller the **current** version and, while a rotation's overlap lasts, the **previous** one, so connections opened
with the old password keep working until the target stops accepting it. credon runs beside the service as a sidecar (a
unix socket) or on the network (mutual TLS).

This repository is credon's **client side and its protocol**:

- the Go client library, `github.com/nnicora/credon`;
- the protocol's contract — the wire API, the byte layouts and the conformance vectors — which clients in other
  languages implement;
- the gRPC API definition, `proto/v1`.

credon's server (its binary, container image and Helm chart) is distributed separately and uses this repository at a
released version.

## Using the Go library

```sh
go get github.com/nnicora/credon
```

```go
c, err := credon.New("unix:///run/credon/credon.sock",
	credon.WithServerUID(10444),                          // the uid credon's image runs as
	credon.WithRequestKeyFile("/etc/app/credon/orders.key"), // the caller's Ed25519 request key
	credon.WithIdentityFingerprint("sha256:<what credon logs at start>"),
	credon.WithRequiredPins(),
)
if err != nil {
	return err
}
defer c.Close()

cred, err := c.GetCredential(ctx, "orders-db")
if err != nil {
	return err
}
defer cred.Zero()
db, err := connect(cred.Current.Username, cred.Current.Value)
```

The library checks every answer before returning it: the request is signed by the caller's request key, the answer is
sealed to a key made for that one request and signed by credon's identity, and a pinned identity refuses any other
server. Without a pin the client trusts the identity of the first answer it verifies and holds every later one to it.
`go doc github.com/nnicora/credon` is the reference.

An application imports these packages, and no other:

| package | for |
| --- | --- |
| `github.com/nnicora/credon` | the library |
| `github.com/nnicora/credon/credontest` | an in-process credon, for an application's tests |
| `github.com/nnicora/credon/conformance` | the protocol's vectors and a runner, for a client in another language |

`wire` and `peercred` are the protocol's implementation, exported for credon's server and for other implementers.

## The protocol

| document | what it is |
| --- | --- |
| [spec/api.md](spec/api.md) | the wire API and protocol, byte by byte: the message, the transcripts, the signatures, the seal, the record, the errors, and the order of a client's checks |
| [spec/compatibility.md](spec/compatibility.md) | what is versioned, and the compatibility policy |
| [spec/vectors](spec/vectors) | the conformance vectors |
| [proto/v1](proto/v1) | the gRPC service, and its OpenAPI description |

## Developing

Go 1.27.4 or later. The tests run under the FIPS 140-3 Go Cryptographic Module, as releases are built:

```sh
make check          # build, vet, tests (FIPS), the API and vector checks, lint
make test-race      # the race detector
make proto-gen      # regenerate proto/ with the pinned generators (make install-proto-tools)
make lint-proto     # buf format and lint (buf v1.73.0 on PATH)
```

A change to the protocol — a transcript, a layout, a label — lands here first, with the spec and the vectors
(`make update-vectors`, then review the diff); credon's server then moves to it.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

Apache License 2.0: see [LICENSE](LICENSE).
