.PHONY: fmt vet test build build-linux build-windows clean

fmt:
	gofmt -w $$(find . -name '*.go' -not -path './.git/*')

vet:
	go vet ./...

test:
	go test ./...

build:
	mkdir -p dist
	go build -o dist/dnsproxy ./cmd/dnsproxy

build-linux:
	./scripts/build-linux.sh

build-windows:
	powershell -ExecutionPolicy Bypass -File ./scripts/build-windows.ps1

clean:
	rm -rf dist build
