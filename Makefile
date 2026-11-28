VERSION ?= 0.1.0
LDFLAGS := -s -w -X main.version=$(VERSION)
OUT := dist

.PHONY: build test dist clean
build:
	go build -ldflags "-X main.version=$(VERSION)" -o bin/sshpair ./cmd/sshpair

test:
	go test ./...

dist:
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/sshpair-macos-arm64       ./cmd/sshpair
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/sshpair-macos-amd64       ./cmd/sshpair
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/sshpair-linux-amd64       ./cmd/sshpair
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/sshpair-linux-arm64       ./cmd/sshpair
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o $(OUT)/sshpair-windows-amd64.exe ./cmd/sshpair

clean:
	rm -rf bin $(OUT)
