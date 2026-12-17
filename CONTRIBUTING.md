# Contributing

LoginProxy is pre-release. Issues and pull requests are welcome, but the
design is still settling: for anything larger than a fix, open an issue to
discuss it first.

Security problems go through [SECURITY.md](SECURITY.md), never a public
issue.

## Before you start

- [docs/BLUEPRINT.md](docs/BLUEPRINT.md) is the architecture, and
  [docs/adr/](docs/adr/) records the decisions taken while building it. A
  change that reverses or extends a decision needs a new ADR.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) is the contract with downstream
  applications. Changes to it need particular care.
- LoginProxy enforces security properties centrally, so that applications
  behind it do not each have to. Prefer changes that keep it that way.

## Development

Go 1.27 or later and `make`:

```sh
make check   # gofmt, go vet, go test
make race    # tests with the race detector
make e2e     # end-to-end check with the built binaries (needs curl)
```

[docs/TESTING.md](docs/TESTING.md) describes the tests, fuzzers and
end-to-end check. A pull request should pass `make check race e2e`, add
tests for new behaviour, and update the documentation it affects.

Dependencies are kept few on purpose. Adding one needs a reason.

## Licence

By contributing you agree that your contribution is licensed under the
[MIT License](LICENSE).
