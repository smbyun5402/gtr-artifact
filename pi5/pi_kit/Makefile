OPENSSL_PREFIX ?=
CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
ifneq ($(strip $(OPENSSL_PREFIX)),)
# OpenSSL installs libraries in lib64 on some builds and lib on others.
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -L$(OPENSSL_PREFIX)/lib64 -L$(OPENSSL_PREFIX)/lib
LDFLAGS += -Wl,-rpath,$(OPENSSL_PREFIX)/lib64 -Wl,-rpath,$(OPENSSL_PREFIX)/lib
endif

gtr_pi_bench: gtr_pi_bench.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS) -lcrypto

clean:
	rm -f gtr_pi_bench
