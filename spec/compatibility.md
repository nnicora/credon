# Compatibility

credon and its clients speak **one** protocol version, `credon/v1`, built together from this repository. Nothing is
negotiated.

## What is versioned

| item | version | where it is bound |
| --- | --- | --- |
| the API | `credon.v1` (the proto package) | every RPC and message name, the HTTP route |
| the transcript version | 1 | after the label in the request and response transcripts and the HPKE info string |
| the credential record | version byte 1 | the record's first byte |

A change to a layout is a new version of that item, made in place: the old one is not read. Nothing signed or sealed
under one version verifies or opens under another, by construction — the version is in what is signed and sealed.

## Policy

- **The API**: fields and RPCs are added, changed or removed in place (`make proto-gen`); a client ignores an answer's
  field it does not have, a server refuses a request's field it does not have. A new API version is a new proto
  package.
- **The library**: until 1.0, a release may change the Go API; `testdata/api.txt` records it, and every change is in
  CHANGELOG.md. A client and a server are deployed at the same protocol version.
- **The vectors** are rewritten only with a protocol change (`make update-vectors`), and the diff is reviewed.
