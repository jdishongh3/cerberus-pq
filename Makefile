CC       ?= gcc
CFLAGS   := -std=c11 -D_POSIX_C_SOURCE=200809L -O3 -Wall -Wextra -Wpedantic -Werror -Iinclude -pthread
SANFLAGS := -std=c11 -D_POSIX_C_SOURCE=200809L -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -Wall -Wextra -Wpedantic -Werror -Iinclude -pthread
TSNFLAGS := -std=c11 -D_POSIX_C_SOURCE=200809L -O1 -g -fno-omit-frame-pointer -fsanitize=thread -Wall -Wextra -Wpedantic -Werror -Iinclude -pthread
LDLIBS   := -lm -pthread

CORE_SRCS := src/keccak.c src/simd_ntt.c src/mlkem768.c src/mldsa65.c src/threshold_dsa.c src/threshold_kem.c src/x509_pq.c src/mpc_net.c src/chaos.c
HEADERS   := $(wildcard include/cerberus/*.h)

.PHONY: all build test asan clang-asan tsan chaos bench interop clean check

all: build

cerberus-pq: $(CORE_SRCS) src/main.c $(HEADERS)
	$(CC) $(CFLAGS) $(CORE_SRCS) src/main.c -o cerberus-pq $(LDLIBS)
	strip --strip-unneeded cerberus-pq 2>/dev/null || true

build: cerberus-pq

test: $(CORE_SRCS) tests/test_cerberus.c $(HEADERS)
	$(CC) $(CFLAGS) $(CORE_SRCS) tests/test_cerberus.c -o test_cerberus $(LDLIBS)
	./test_cerberus

asan: $(CORE_SRCS) tests/test_cerberus.c $(HEADERS)
	$(CC) $(SANFLAGS) $(CORE_SRCS) tests/test_cerberus.c -o test_cerberus_asan $(LDLIBS)
	./test_cerberus_asan

clang-asan: $(CORE_SRCS) tests/test_cerberus.c $(HEADERS)
	clang $(SANFLAGS) $(CORE_SRCS) tests/test_cerberus.c -o test_cerberus_clang_asan $(LDLIBS)
	./test_cerberus_clang_asan

tsan: $(CORE_SRCS) tests/test_cerberus.c $(HEADERS)
	$(CC) $(TSNFLAGS) $(CORE_SRCS) tests/test_cerberus.c -o test_cerberus_tsan $(LDLIBS)
	./test_cerberus_tsan

chaos: cerberus-pq
	./cerberus-pq chaos --report docs/report.html

bench: cerberus-pq
	./cerberus-pq bench

interop: cerberus-pq
	./cerberus-pq openssl-interop

check: test asan tsan build
	./cerberus-pq chaos --report docs/report.html
	./cerberus-pq bench

clean:
	rm -f cerberus-pq test_cerberus test_cerberus_asan test_cerberus_clang_asan test_cerberus_tsan
