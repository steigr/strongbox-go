.PHONY: all
all: build

.PHONY: build
build:
	mkdir -p bin
	go build -o bin/strongbox -ldflags "-w -s" ./cmd/strongbox

# Runs against a real Strongbox; see cmd/strongbox/truncation_integration_test.go.
.PHONY: test-integration
test-integration:
	STRONGBOX_INTEGRATION=1 go test ./cmd/strongbox -run Integration -v -count=1
