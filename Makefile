export GOTOOLCHAIN := local

.PHONY: build test keys clean

build:
	go build -o bin/toyvpn ./cmd/toyvpn

test:
	go vet ./...
	go test -race -count=1 ./...

# Private keys are created with umask 077 (only you can read them).
keys: build
	@mkdir -p keys
	@for side in server client; do \
		if [ -f keys/$$side.key ]; then echo "keys/$$side.key exists, keeping it"; continue; fi; \
		(umask 077 && ./bin/toyvpn genkey > keys/$$side.key) || exit 1; \
		./bin/toyvpn pubkey < keys/$$side.key > keys/$$side.pub || exit 1; \
		echo "created keys/$$side.key and keys/$$side.pub"; \
	done

clean:
	rm -rf bin
