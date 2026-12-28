.PHONY: build build-all clean test test-race test-cover test-verbose bench run fmt vet cyclo lint help

BINARY_NAME=gih-sorgu
# .exe on Windows, empty on the other systems
EXE=$(shell go env GOEXE)
DIST_DIR=dist
GOOS=$(shell go env GOOS)
GOARCH=$(shell go env GOARCH)
VERSION=$(or $(patsubst v%,%,$(shell git describe --tags --abbrev=0 2>/dev/null)),dev)
COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "local")
BUILD_TIME=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS=-s -w -X 'main.Version=$(VERSION)' -X 'main.BuildCommit=$(COMMIT)' -X 'main.BuildTime=$(BUILD_TIME)'

build:
	go build -ldflags "$(LDFLAGS)" -o $(BINARY_NAME)$(EXE) .

build-all:
	@mkdir -p $(DIST_DIR)
	GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY_NAME)-windows-amd64.exe .
	GOOS=windows GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY_NAME)-windows-arm64.exe .
	GOOS=linux GOARCH=amd64   go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY_NAME)-linux-amd64 .
	GOOS=linux GOARCH=arm64   go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY_NAME)-linux-arm64 .
	GOOS=darwin GOARCH=amd64  go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY_NAME)-darwin-amd64 .
	GOOS=darwin GOARCH=arm64  go build -ldflags "$(LDFLAGS)" -o $(DIST_DIR)/$(BINARY_NAME)-darwin-arm64 .

clean:
	rm -f $(BINARY_NAME)$(EXE)
	rm -rf $(DIST_DIR)
	go clean

test:
	go test ./...

test-race:
	go test -race ./...

test-cover:
	go test -cover ./...

test-verbose:
	go test -v ./...

bench:
	go test -bench=. -benchmem ./...

run: build
	./$(BINARY_NAME)$(EXE)

fmt:
	go fmt ./...

vet:
	go vet ./...

# Fails when a function has a cyclomatic complexity above 10
cyclo:
	go run github.com/fzipp/gocyclo/cmd/gocyclo@v0.6.0 -over 10 .

lint: fmt vet cyclo

help:
	@echo "Kullanılabilir hedefler:"
	@echo "  build        - Geçerli platform için ikili dosya derle"
	@echo "  build-all    - Tüm platformlar için çapraz derle (dist/)"
	@echo "  clean        - Derleme çıktılarını temizle"
	@echo "  test         - Tüm testleri çalıştır"
	@echo "  test-race    - Testleri race dedektörü ile çalıştır"
	@echo "  test-cover   - Testleri kapsam ölçümüyle çalıştır"
	@echo "  test-verbose - Testleri ayrıntılı çıktı ile çalıştır"
	@echo "  bench        - Benchmark'ları çalıştır"
	@echo "  run          - Derle ve çalıştır"
	@echo "  fmt          - Kodu biçimlendir"
	@echo "  vet          - go vet çalıştır"
	@echo "  cyclo        - Fonksiyon karmaşıklığını denetle (en fazla 10)"
	@echo "  lint         - fmt, vet ve cyclo çalıştır"
