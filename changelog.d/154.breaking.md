- The Go SDK now needs Go 1.26 or newer (`go.mod` was `go 1.22`, a
  release out of support), and requires `klauspost/compress` v1.21.0,
  which fixes GO-2026-6865 (a panic on some two-block zstd frames,
  reachable from `DecodeBody` on a `zstd` response). CI takes its Go
  version from `agents/go/go.mod` and runs the Go tests with `-race`.
