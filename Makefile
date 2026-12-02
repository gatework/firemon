STANDARDS_DIR ?=
include standard.mk

.PHONY: build fuzz corpus pilot

CHECK_EXTRA += fuzz pilot
build: FIREMON_BIN ?= $(CURDIR)/bin/firemon

build:
	$(GO) build -o "$(FIREMON_BIN)" ./cmd/firemon

# Short fuzz passes over the algebra, native device parsers and cloud policy scripts.
fuzz:
	$(GO) test -run '^$$' -fuzz '^FuzzRegion$$' -fuzztime=10s ./traffic
	$(GO) test -run '^$$' -fuzz '^FuzzDomainSet$$' -fuzztime=10s ./traffic
	$(GO) test -run '^$$' -fuzz '^FuzzParse$$' -fuzztime=10s ./vendors/hillstone
	$(GO) test -run '^$$' -fuzz '^FuzzParse$$' -fuzztime=10s ./vendors/paloalto
	$(GO) test -run '^$$' -fuzz '^FuzzScript$$' -fuzztime=10s ./vendors/aliyuncloudfw
	$(GO) test -run '^$$' -fuzz '^FuzzParseHits$$' -fuzztime=10s ./vendors/hillstone
	$(GO) test -run '^$$' -fuzz '^FuzzParseHits$$' -fuzztime=10s ./vendors/paloalto
	$(GO) test -run '^$$' -fuzz '^FuzzDecode$$' -fuzztime=10s ./planfile
	$(GO) test -run '^$$' -fuzz '^FuzzTranslate$$' -fuzztime=10s ./migrate
	$(GO) test -run '^$$' -fuzz '^FuzzParse$$' -fuzztime=10s ./intake

# Public forwarding-mode acceptance. Set FIREMON_BIN to a local binary to
# exercise a particular artifact; otherwise the test builds a temporary CLI.
pilot:
	@bin="$(FIREMON_BIN)"; case "$$bin" in /*|'') ;; *) bin="$(CURDIR)/$$bin";; esac; \
	FIREMON_BIN="$$bin" $(GO) test -tags=integration -count=1 -run '^TestBinaryPilot$$' ./cmd/firemon

# Parses the private configuration corpus named by FIREMON_CORPUS (TST-3)
# and proves the core algorithms on it: the query engine against the
# first-match oracle, and design, convergence and migration closed loops.
corpus:
	@test -n "$(FIREMON_CORPUS)" || { echo "set FIREMON_CORPUS to a directory of device configurations"; exit 1; }
	@bin="$(FIREMON_BIN)"; case "$$bin" in /*|'') ;; *) bin="$(CURDIR)/$$bin";; esac; \
	FIREMON_BIN="$$bin" $(GO) test -v -count=1 -timeout 40m -run Corpus ./cmd/firemon ./vendors/... ./migrate ./internal/oracle
