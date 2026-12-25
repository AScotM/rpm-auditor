GO ?= go
PREFIX ?= /usr/local
DESTDIR ?=
BINARY := rpm-auditor

.PHONY: all build test vet check install clean

all: build

build:
	CGO_ENABLED=0 $(GO) build -buildvcs=false -trimpath -o $(BINARY) .

test:
	$(GO) test -v ./...

vet:
	$(GO) vet ./...

check: test vet

install: build
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 0755 $(BINARY) "$(DESTDIR)$(PREFIX)/bin/$(BINARY)"

clean:
	rm -f $(BINARY)
