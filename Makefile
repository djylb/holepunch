.PHONY: ci fmt vet vet-modules cross-vet lint static golangci-lint staticcheck fieldalignment check-32bit test race build-modules

ci: fmt build-modules vet cross-vet lint static race

fmt:
ifeq ($(OS),Windows_NT)
	@powershell -NoProfile -Command "$$out = gofmt -l .; if ($$LASTEXITCODE) { exit $$LASTEXITCODE }; if ($$out) { $$out; exit 1 }"
else
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
endif

vet: vet-modules
	go vet -tags load ./e2e/

vet-modules:
	go vet ./...
	go vet -tags holepunch_faultinject ./...
	cd standalone && go vet ./... && go vet -tags holepunch_faultinject ./...

# Exercise the platform-specific socket implementations even on a single
# development host. Native vet above covers the current target.
vet_host := $(shell go env GOOS GOARCH)
cross-vet:
ifneq ($(vet_host),linux amd64)
	$(MAKE) vet-modules GOOS=linux GOARCH=amd64 CGO_ENABLED=0
endif
ifneq ($(vet_host),windows amd64)
	$(MAKE) vet-modules GOOS=windows GOARCH=amd64 CGO_ENABLED=0
endif
ifneq ($(vet_host),darwin arm64)
	$(MAKE) vet-modules GOOS=darwin GOARCH=arm64 CGO_ENABLED=0
endif

# The static checks job runs this same target. Pin the external analyzers
# without adding tools to either module or relying on binaries on PATH.
GOLANGCI_LINT := github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
LINT_CONFIG := $(CURDIR)/.golangci.yml

static: export GOWORK = off
static: golangci-lint staticcheck fieldalignment check-32bit

golangci-lint:
	go run $(GOLANGCI_LINT) run --config "$(LINT_CONFIG)" ./...
	go -C standalone run $(GOLANGCI_LINT) run --config "$(LINT_CONFIG)" ./...
	go run $(GOLANGCI_LINT) run --config "$(LINT_CONFIG)" --build-tags holepunch_faultinject ./...
	go -C standalone run $(GOLANGCI_LINT) run --config "$(LINT_CONFIG)" --build-tags holepunch_faultinject ./...

staticcheck:
	go run $(STATICCHECK) -checks all ./...
	go run $(STATICCHECK) -checks all -tags holepunch_faultinject ./...
	go -C standalone run $(STATICCHECK) -checks all ./...
	go -C standalone run $(STATICCHECK) -checks all -tags holepunch_faultinject ./...

check-32bit: export GOOS = linux
check-32bit:
	$(MAKE) vet-386 GOARCH=386
	$(MAKE) build-modules GOARCH=arm

.PHONY: vet-386
vet-386:
	go vet ./...
	go -C standalone vet ./...

fieldalignment:
	go run ./tools/fieldalignment.go

lint:
	go run ./tools/lintcheck ./...
	cd standalone && go run github.com/djylb/holepunch/tools/lintcheck ./...

test:
	go test -count=1 ./...

# Windows can relocate a non-ASLR executable beyond the Go race detector's
# application address range. A low preferred base with ASLR keeps the image
# relocatable within that range. Apply this only to Windows amd64 race tests.
ifeq ($(OS),Windows_NT)
RACE_LDFLAGS := -ldflags=-extldflags=-Wl,--dynamicbase,--disable-high-entropy-va,--image-base,0x400000
endif

race:
	go test -race $(RACE_LDFLAGS) -count=1 ./...
	go test -race $(RACE_LDFLAGS) -count=1 -tags holepunch_faultinject ./...
	cd standalone && go test -race $(RACE_LDFLAGS) -count=1 ./...
	cd standalone && go test -race $(RACE_LDFLAGS) -count=1 -tags holepunch_faultinject ./...

build-modules: export GOWORK = off
build-modules:
	go build ./...
	go -C standalone build ./...
