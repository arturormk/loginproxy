VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
LDFLAGS := -s -w -X github.com/arturormk/loginproxy/internal/version.Version=$(VERSION)
GOFLAGS := -trimpath

.PHONY: all build test race vet fmt check e2e fuzz bench clean

all: check build

build:
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o bin/loginproxy ./cmd/loginproxy
	CGO_ENABLED=0 go build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o bin/loginproxyctl ./cmd/loginproxyctl
	CGO_ENABLED=0 go build $(GOFLAGS) -o bin/refapp ./examples/refapp

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

check: fmt vet test

# End-to-end check with the built binaries (docs/TESTING.md).
e2e: build
	examples/deployment/check.sh

# Each fuzzer for FUZZTIME (docs/TESTING.md).
FUZZTIME ?= 30s
fuzz:
	go test ./internal/authreq -run '^$$' -fuzz '^FuzzCredentialRemoval$$' -fuzztime $(FUZZTIME)
	go test ./internal/proxy -run '^$$' -fuzz '^FuzzRequestSanitisation$$' -fuzztime $(FUZZTIME)
	go test ./internal/proxy -run '^$$' -fuzz '^FuzzPathPrefixEscape$$' -fuzztime $(FUZZTIME)
	go test ./internal/proxy -run '^$$' -fuzz '^FuzzCookieStripping$$' -fuzztime $(FUZZTIME)
	go test ./internal/session -run '^$$' -fuzz '^FuzzParsePatch$$' -fuzztime $(FUZZTIME)
	go test ./internal/config -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/sshsig -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/webauthn -run '^$$' -fuzz '^FuzzCBOR$$' -fuzztime $(FUZZTIME)
	go test ./internal/webauthn -run '^$$' -fuzz '^FuzzParseResponses$$' -fuzztime $(FUZZTIME)

# Benchmarks of docs/PERFORMANCE.md.
bench:
	go test ./internal/proxy ./internal/session ./internal/realm -run '^$$' -bench . -benchmem

clean:
	rm -rf bin
