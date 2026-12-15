VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0-dev)
LDFLAGS := -s -w -X loginproxy/internal/version.Version=$(VERSION)
GOFLAGS := -trimpath

.PHONY: all build test race vet fmt check run-demo clean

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

clean:
	rm -rf bin
