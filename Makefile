VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
DIST_DIR := dist

.PHONY: all test lint build-linux clean

all: test lint

test:
	go vet ./...
	go test -race ./...

lint:
	golangci-lint run

build-linux:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/proomops-agent-linux-amd64 ./cmd/proomops-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/proomops-agent-linux-arm64 ./cmd/proomops-agent
	cd $(DIST_DIR) && sha256sum proomops-agent-linux-* > SHA256SUMS 2>/dev/null || shasum -a 256 proomops-agent-linux-* > SHA256SUMS

clean:
	rm -rf $(DIST_DIR)
