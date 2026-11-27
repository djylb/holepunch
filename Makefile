.PHONY: ci fmt vet vet-modules cross-vet lint fieldalignment test race build-modules

ci: fmt build-modules vet cross-vet lint fieldalignment race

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
	cd quicpath && go vet ./...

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

fieldalignment:
	go run ./tools/fieldalignment.go

lint:
	go run ./tools/lintcheck ./...
	cd standalone && go run github.com/djylb/holepunch/tools/lintcheck ./...
	cd quicpath && go run github.com/djylb/holepunch/tools/lintcheck ./...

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
	cd quicpath && go test -race $(RACE_LDFLAGS) -count=1 ./...

build-modules: export GOWORK = off
build-modules:
	go build ./...
	go -C standalone build ./...
	go -C quicpath build ./...
