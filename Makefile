SHELL := /bin/sh

# The name of the executable (default is current directory name)
TARGET := ginit
.DEFAULT_GOAL: $(TARGET)

# These will be provided to the target
VERSION := 0.0.1
BUILD := `git rev-parse HEAD`

# Operating System Default (LINUX)
TARGETOS=linux

# Use linker flags to provide version/build settings to the target
LDFLAGS=-ldflags "-s -w -X=main.Version=$(VERSION) -X=main.Build=$(BUILD) -extldflags -static"

# go source files, ignore vendor directory
SRC = $(shell find . -type f -name '*.go' -not -path "./vendor/*")

DOCKERTAG ?= $(VERSION)
REPOSITORY = thebsdbox

.PHONY: all build clean install uninstall fmt simplify check run generate release-assets shirudo-prereqs shirudo-check shirudo-test shirudo-script-tests

# Build all seven release assets in Docker and extract them on success.
# Only Docker/Buildx is required on the host; Ubuntu 26.04 provides build tools.
# Environment overrides include OUTPUT_DIR, KERNEL_VERSION, LLVM and JOBS.
release-assets:
	@bash ./shirudo/build.sh build

shirudo-prereqs:
	@bash ./shirudo/build.sh prereqs

shirudo-check:
	@bash ./shirudo/build.sh check

shirudo-test:
	@bash ./shirudo/build.sh all

shirudo-script-tests:
	@docker buildx build --platform linux/amd64 --target shirudo-script-tests --load -t shirudo-script-tests:local -f initrd.Dockerfile .

all: check install

$(TARGET): $(SRC)
	@go build $(LDFLAGS) -o $(TARGET)

build: $(TARGET)
	@true

clean:
	@rm -f $(TARGET)

install:
	@echo Building and Installing project
	@go install $(LDFLAGS)

uninstall: clean
	@rm -f $$(which ${TARGET})

# Regenerate the committed eBPF objects (needs clang and libbpf headers)
generate:
	@go generate ./pkg/bpffsguard/

fmt:
	@gofmt -l -w $(SRC)

demo:
	@cd demo
	@docker buildx build  --platform linux/amd64,linux/arm64,linux/arm/v7 --push -t $(REPOSITORY)/$(TARGET):$(DOCKERTAG) .
	@echo New Multi Architecture Docker image created
	@cd ..

# This is typically only for quick testing
dockerx86:
	@docker buildx build  --platform linux/amd64 --load -t $(REPOSITORY)/$(TARGET):$(DOCKERTAG) -f initrd.Dockerfile .
	@echo New Multi Architecture Docker image created

docker:
	@docker buildx build  --platform linux/amd64,linux/arm64,linux/arm/v7 --push -t $(REPOSITORY)/$(TARGET):$(DOCKERTAG) -f initrd.Dockerfile .
	@echo New Multi Architecture Docker image created

# This is typically only for quick testing
getramdisk:

	@ID=$$(docker create $(REPOSITORY)/$(TARGET):$(DOCKERTAG) null); \
	test -n "$$ID" || exit 1; \
	trap 'docker rm -f "$$ID" >/dev/null 2>&1 || true' EXIT; \
	for ramdisk in initramfs-init.cpio.gz initramfs-busybox.cpio.gz initramfs.cpio.gz; do \
		docker cp "$$ID:/$$ramdisk" "$$ramdisk" || exit 1; \
	done
	@echo Extracted all three ramdisks

simplify:
	@gofmt -s -l -w $(SRC)

check:
	@test -z $(shell gofmt -l main.go | tee /dev/stderr) || echo "[WARN] Fix formatting issues with 'make fmt'"
	@for d in $$(go list ./... | grep -v /vendor/); do golint $${d}; done
	@go tool vet ${SRC}

run: install
	@$(TARGET)