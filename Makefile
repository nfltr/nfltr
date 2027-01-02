# The checks of this tree; .github/workflows/ci.yml runs them.
export GOFLAGS := -mod=vendor
# What a release has: nfltr for all of them, the two small programs for all but
# android/arm64 (Termux).
AGENT_PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 android/arm64
PROGRAMS := ./cmd/nfltr ./send/cmd/nfltr-send ./pipe/cmd/nfltr-pipe
PKGS ?= ./...

.PHONY: check build build-cross test test-race vet fmt docs-generate spec spec-quick spec-long spec-org spec-proverif spec-send spec-pipe spec-identity spec-phoneapprove spec-oneagent spec-relay spec-relaycore spec-proverif-relay spec-proverif-relaycore

check: fmt build vet

build: # bin/nfltr, bin/nfltr-send, bin/nfltr-pipe
	CGO_ENABLED=0 go build -trimpath -o bin/ $(PROGRAMS)

build-cross: # every platform a release has
	@set -e; for p in $(filter-out android/arm64,$(AGENT_PLATFORMS)); do echo "build $$p"; \
		CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} go build -trimpath -o bin/$${p%/*}-$${p#*/}/ $(PROGRAMS); done
	@echo "build android/arm64"; CGO_ENABLED=0 GOOS=android GOARCH=arm64 \
		go build -trimpath -ldflags=-checklinkname=0 -o bin/android-arm64/ ./cmd/nfltr

# One nfltr and one nfltr-relay for all the packages.
test:
	@d=$$(mktemp -d); NFLTR_TEST_BIN=$$d/nfltr go test -timeout 30m $(PKGS); rc=$$?; rm -rf "$$d"; exit $$rc
test-race:
	@d=$$(mktemp -d); NFLTR_TEST_BIN=$$d/nfltr go test -race -timeout 30m $(PKGS); rc=$$?; rm -rf "$$d"; exit $$rc

vet:
	go vet ./...
# The documents made from the code: docs/reference, web/docs/cli.html.
docs-generate:
	go run -tags nfltr_docsgen ./cmd/nfltr docs generate --write .
	NFLTR_DOCS_WRITE=1 go test -count=1 -run 'DocIsCurrent$$' ./cmd/tools/docs-ref ./cmd/nfltr
fmt:
	@out=$$(gofmt -l $$(ls -d */ | grep -v '^vendor/')); [ -z "$$out" ] || { echo "not formatted: $$out"; exit 1; }

# The models with their planted faults, which must fail. Each change runs
# spec-quick (.github/workflows/ci.yml); spec-long takes hours on a small
# machine, so the maintainers run it before each release.
ORG_LONG := passon rootheld
spec-quick: spec spec-org spec-proverif
spec-long: $(addprefix spec-org-,$(ORG_LONG))

# The TLA+ models of the client, the protocol, the relay core, send and pipe.
spec: spec-send spec-pipe spec-identity spec-phoneapprove spec-oneagent spec-relay spec-relaycore
spec-identity spec-phoneapprove spec-oneagent:
	./scripts/$@.sh ci
spec-relay:
	cd relay && ./scripts/spec.sh check
# Each of the three runs a third of the configurations.
spec-relaycore: spec-relaycore-1 spec-relaycore-2 spec-relaycore-3
spec-relaycore-%:
	cd relaycore && CHECK_PART=$*/3 GOFLAGS=-mod=readonly ./scripts/spec.sh check # reads a model of the link module, which vendor/ has not
spec-send spec-pipe: spec-%:
	cd $* && t=$$(sh scripts/fetch-tla.sh) && \
		TLA_JAVA=$$(echo "$$t" | sed -n 1p) TLA_JAR=$$(echo "$$t" | sed -n 2p) sh spec/check.sh
# Enrolment, grants, people and revocation of an organisation, a model each.
ORG_SPECS := enrol orgmove pair orgidp appenrol onegroup codescope grant crossgrant partnerroot people
spec-org: $(addprefix spec-org-,$(ORG_SPECS))
spec-org-%:
	cd relay && ./scripts/spec-$*.sh ci
spec-proverif: spec-proverif-relay spec-proverif-relaycore
spec-proverif-relay spec-proverif-relaycore: spec-proverif-%:
	cd $* && ./spec/proverif/run.sh
