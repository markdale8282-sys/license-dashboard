BIN := ros-panel

.PHONY: all build run test clean keygen

all: build

build:
	go build -trimpath -ldflags "-s -w" -o $(BIN) .

run: build
	./$(BIN)

keygen: build
	./$(BIN) -cmd keygen | tee data/panel_ec.pub.pem

test: build
	bash tools/smoke.sh

clean:
	rm -f $(BIN) /tmp/leasecheck
