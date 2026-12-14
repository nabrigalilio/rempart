# Rempart2 — Rempart2_NNpsk0_MLKEM1024_ChaChaPoly_SHA384
#
#   make            build bin/server, bin/sender, bin/rempart2-keygen, bin/rempart2-enroll, bin/test_handshake
#   make test       unit tests + UDP loopback test
#   make clean

CC      ?= gcc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -Werror -Wshadow -Wformat=2 \
           -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
DEPFLAGS = -MMD -MP

# leancrypto: project-local release build (third_party/leancrypto) if present
LEANCRYPTO_PREFIX ?= $(if $(wildcard third_party/leancrypto/lib/libleancrypto.so),$(abspath third_party/leancrypto),/usr/local)
CPPFLAGS += -Isrc -I$(LEANCRYPTO_PREFIX)/include
LDFLAGS  += -pie -Wl,-z,relro,-z,now -L$(LEANCRYPTO_PREFIX)/lib -Wl,-rpath,$(LEANCRYPTO_PREFIX)/lib
LDLIBS   += -lleancrypto

# TPM 2.0 fixed ClientID (tpm2-tss) when available; TPM=0 forces a build without it
TSS_PKGS = tss2-esys tss2-rc tss2-tctildr
TPM ?= $(shell pkg-config --exists $(TSS_PKGS) && echo 1 || echo 0)
ifeq ($(TPM),1)
CPPFLAGS += -DQN_HAVE_TPM $(shell pkg-config --cflags $(TSS_PKGS))
LDLIBS   += $(shell pkg-config --libs $(TSS_PKGS))
endif

BUILD = build
BIN   = bin

LIB_SRCS = \
	src/util/qn_util.c \
	src/util/qn_show.c \
	src/crypto/qn_crypto.c \
	src/core/qn_auth.c \
	src/core/qn_hostkey.c \
	src/core/qn_tpm.c \
	src/core/qn_session.c \
	src/core/qn_peer.c \
	src/protocol/qn_handshake.c \
	src/protocol/qn_fragment.c \
	src/protocol/qn_cookie.c \
	src/protocol/qn_transport.c \
	src/config/qn_config.c \
	src/config/qn_conf.c \
	src/network/qn_udp.c

LIB_OBJS = $(LIB_SRCS:%.c=$(BUILD)/%.o)
LIB      = $(BUILD)/librempart2.a

PROGS = $(BIN)/server $(BIN)/sender $(BIN)/rempart2-keygen $(BIN)/rempart2-enroll $(BIN)/test_handshake

.PHONY: all test bench kat clean

all: $(PROGS)

$(BUILD)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

$(LIB): $(LIB_OBJS)
	$(AR) rcs $@ $^

$(BIN)/server: $(BUILD)/apps/server.o $(LIB)
$(BIN)/sender: $(BUILD)/apps/sender.o $(LIB)
$(BIN)/rempart2-keygen: $(BUILD)/apps/keygen.o $(LIB)
$(BIN)/rempart2-enroll: $(BUILD)/apps/enroll.o $(LIB)
$(BIN)/test_handshake: $(BUILD)/tests/test_handshake.o $(LIB)

$(PROGS):
	@mkdir -p $(BIN)
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -o $@

test: all
	./$(BIN)/test_handshake
	./tests/test_udp.sh

$(BIN)/bench_protocols: $(BUILD)/tests/bench_protocols.o $(LIB)
	@mkdir -p $(BIN)
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -lssl -lcrypto -o $@

bench: $(BIN)/bench_protocols
	./$(BIN)/bench_protocols

$(BIN)/test_kat_ct: $(BUILD)/tests/test_kat_ct.o $(LIB)
	@mkdir -p $(BIN)
	$(CC) $(LDFLAGS) $^ $(LDLIBS) -lm -o $@

kat: $(BIN)/test_kat_ct
	./$(BIN)/test_kat_ct

clean:
	rm -rf $(BUILD) $(BIN)

-include $(LIB_OBJS:.o=.d) $(BUILD)/apps/*.d $(BUILD)/tests/*.d
