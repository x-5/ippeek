BUILD_DIR       ?= build-release
NOTLS_BUILD_DIR ?= build-notls
ASAN_BUILD_DIR  ?= build-asan
GENERATOR       ?= Ninja
VERSION         ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 2.0.0-cpp)

.PHONY: help build build-notls build-asan test test-notls test-asan test-all docker-image clean

help:
	@echo "ippeek C++20 Build Targets:"
	@echo "  make build        - Build Release binary with OpenSSL TLS enabled ($(BUILD_DIR)/ippeek)"
	@echo "  make build-notls  - Build minimal zero-external-dependency binary without TLS ($(NOTLS_BUILD_DIR)/ippeek)"
	@echo "  make build-asan   - Build Debug binary with ASan + UBSan ($(ASAN_BUILD_DIR)/ippeek)"
	@echo "  make test         - Run full CTest suite (Release + TLS)"
	@echo "  make test-notls   - Run full CTest suite (MinSizeRel, no TLS)"
	@echo "  make test-asan    - Run full CTest suite under ASan + UBSan"
	@echo "  make test-all     - Run all three build & test matrices"
	@echo "  make docker-image - Build minimal multi-stage Docker image"
	@echo "  make clean        - Remove all local build directories"

build:
	cmake -S . -B $(BUILD_DIR) -G $(GENERATOR) \
		-DCMAKE_BUILD_TYPE=Release \
		-DIPPEEK_ENABLE_TLS=ON \
		-DIPPEEK_VERSION_STRING="$(VERSION)"
	cmake --build $(BUILD_DIR)

build-notls:
	cmake -S . -B $(NOTLS_BUILD_DIR) -G $(GENERATOR) \
		-DCMAKE_BUILD_TYPE=MinSizeRel \
		-DIPPEEK_ENABLE_TLS=OFF \
		-DIPPEEK_VERSION_STRING="$(VERSION)"
	cmake --build $(NOTLS_BUILD_DIR)

build-asan:
	cmake -S . -B $(ASAN_BUILD_DIR) -G $(GENERATOR) \
		-DCMAKE_BUILD_TYPE=Debug \
		-DIPPEEK_ENABLE_ASAN=ON \
		-DIPPEEK_ENABLE_TLS=ON \
		-DIPPEEK_VERSION_STRING="$(VERSION)"
	cmake --build $(ASAN_BUILD_DIR)

test: build
	ctest --test-dir $(BUILD_DIR) --output-on-failure

test-notls: build-notls
	ctest --test-dir $(NOTLS_BUILD_DIR) --output-on-failure

test-asan: build-asan
	ctest --test-dir $(ASAN_BUILD_DIR) --output-on-failure

test-all: test test-notls test-asan

docker-image:
	docker build --build-arg VERSION="$(VERSION)" -t ippeek-cpp:latest .

clean:
	rm -rf $(BUILD_DIR) $(NOTLS_BUILD_DIR) $(ASAN_BUILD_DIR) build
