// Package spec holds credon/v1's specification artifacts that code reads: the conformance vectors
// (vectors/credon-conformance-v1.json), which package conformance runs against an implementation. The prose is
// api.md (the protocol) and compatibility.md (what changes how).
package spec

import _ "embed" // the vectors

// ConformanceV1 is the conformance vectors of credon/v1, as JSON (conformance.Vectors).
//
//go:embed vectors/credon-conformance-v1.json
var ConformanceV1 []byte
