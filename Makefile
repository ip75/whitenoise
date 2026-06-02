GO ?= go
GOTOOLCHAIN ?= go1.25.4+auto
CMD_PATH ?= ./cmd/whitenoize
BIN_DIR ?= bin
BINARY ?= whitenoise
CONFIG_JSON ?= config.json

ifeq ($(wildcard $(CONFIG_JSON)),)
$(error $(CONFIG_JSON) not found)
endif

ifeq ($(OS),Windows_NT)
EXE := .exe
else
EXE :=
endif

OUTPUT := $(BIN_DIR)/$(BINARY)$(EXE)

.PHONY: build clean run-server run-client genkey help

help:
	@echo "Targets:"
	@echo "  make build       - build binary to $(OUTPUT)"
	@echo "  make run-server  - run server (needs jq and $(CONFIG_JSON))"
	@echo "  make run-client  - run client with --config $(CONFIG_JSON) (needs jq for psk check)"
	@echo "  make genkey      - print a random PSK key"
	@echo "  make clean       - remove build artifacts"

build: $(BIN_DIR)
	GOTOOLCHAIN="$(GOTOOLCHAIN)" $(GO) build -o "$(OUTPUT)" $(CMD_PATH)

$(BIN_DIR):
	mkdir -p "$(BIN_DIR)"

# run-* use jq to read JSON; install jq or use build.ps1 on Windows.
run-server: build
	@command -v jq >/dev/null 2>&1 || { echo "jq not found; install jq or use ./build.ps1 run-server"; exit 1; }
	@PSK=$$(jq -r '.pskKey // empty' $(CONFIG_JSON)); \
	LISTEN=$$(jq -r '.serverListen // "0.0.0.0:8443"' $(CONFIG_JSON)); \
	T=$$(jq -r '.transport // "tcp"' $(CONFIG_JSON)); \
	TO=$$(jq -r '.timeout // 30' $(CONFIG_JSON)); \
	V=$$(jq -r 'if (.verbose == true) or (.verbose == 1) then "-v" else "" end' $(CONFIG_JSON)); \
	if [ -z "$$PSK" ] || [ "$$PSK" = "null" ] || [ "$$PSK" = "REPLACE_WITH_64_HEX_CHARS" ]; then echo "pskKey empty or placeholder in $(CONFIG_JSON)"; exit 1; fi; \
	"$(OUTPUT)" server "$$PSK" --listen "$$LISTEN" -T "$$T" -t "$$TO" $$V

run-client: build
	@command -v jq >/dev/null 2>&1 || { echo "jq not found; install jq or use ./build.ps1 run-client"; exit 1; }
	@PSK=$$(jq -r '.pskKey // empty' $(CONFIG_JSON)); \
	V=$$(jq -r 'if (.verbose == true) or (.verbose == 1) then "-v" else "" end' $(CONFIG_JSON)); \
	if [ -z "$$PSK" ] || [ "$$PSK" = "null" ] || [ "$$PSK" = "REPLACE_WITH_64_HEX_CHARS" ]; then echo "pskKey empty or placeholder in $(CONFIG_JSON)"; exit 1; fi; \
	"$(OUTPUT)" client --config "$(CONFIG_JSON)" $$V

genkey: build
	"$(OUTPUT)" genkey

clean:
	rm -rf "$(BIN_DIR)"

# see https://github.com/runetfreedom/russia-v2ray-rules-dat for details
updategeo:
    curl -X GET -L https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geoip.dat --output geoip.dat
    curl -X GET -L https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/geosite.dat --output geosite.dat
