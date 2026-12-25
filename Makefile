ARCH := $(shell uname -m)
all: build/sentry.bpf.o build/pass.bpf.o build/extract build/libsentry.so

build:
	mkdir -p build
build/sentry.bpf.o: kernel/sentry.bpf.c kernel/flow.h | build
	clang -O2 -g -target bpf -I/usr/include/$(ARCH)-linux-gnu -Wall -c $< -o $@
build/pass.bpf.o: kernel/pass.bpf.c | build
	clang -O2 -g -target bpf -I/usr/include/$(ARCH)-linux-gnu -Wall -c $< -o $@
build/extract: kernel/extract.c kernel/flow.h | build
	gcc -O2 -Wall -o $@ $<
build/libsentry.so: kernel/extract.c kernel/flow.h | build
	gcc -O2 -Wall -shared -fPIC -o $@ $<
clean:
	rm -rf build
.PHONY: all clean
