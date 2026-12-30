GO ?= go
GOFMT ?= gofmt
GOARCH ?= $(shell $(GO) env GOARCH)
GOOS ?= $(shell $(GO) env GOOS)
EXE = $(if $(filter windows,$(GOOS)),.exe)

.PHONY: build build-all build-linux build-windows build-darwin build-clr-agent verify-clr-agent test replay replay-live vet fmt fmt-check clean

build: | bin
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build -o bin/guardian$(EXE) ./cmd/guardian

build-all: build-linux build-windows build-darwin

build-linux: | bin
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) $(GO) build -o bin/guardian-linux-$(GOARCH) ./cmd/guardian

build-windows: | bin
	CGO_ENABLED=0 GOOS=windows GOARCH=$(GOARCH) $(GO) build -o bin/guardian-windows-$(GOARCH).exe ./cmd/guardian

build-darwin: | bin
	CGO_ENABLED=0 GOOS=darwin GOARCH=$(GOARCH) $(GO) build -o bin/guardian-darwin-$(GOARCH) ./cmd/guardian

build-clr-agent:
	./scripts/build-clr-agent.sh build

verify-clr-agent:
	./scripts/build-clr-agent.sh verify

bin:
	mkdir -p bin

test:
	TZ=UTC $(GO) test -count=1 ./...

replay:
	TZ=UTC $(GO) test -v -count=1 -run TestAttackReplaySuite ./replay

replay-live:
	$(GO) run ./cmd/replay-live

vet:
	$(GO) vet ./...
	GOOS=windows $(GO) vet ./...
	GOOS=darwin $(GO) vet ./...

fmt:
	$(GOFMT) -w .

fmt-check:
	@unformatted="$$($(GOFMT) -l .)" && { \
		[ -z "$$unformatted" ] || { printf 'Files need gofmt:\n%s\n' "$$unformatted"; exit 1; }; \
	}

clean:
	rm -f bin/guardian bin/guardian.exe bin/guardian-linux-* bin/guardian-windows-*.exe bin/guardian-darwin-*
