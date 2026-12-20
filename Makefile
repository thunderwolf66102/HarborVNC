ARCH ?= x64
ifeq ($(ARCH),x64)
CROSS = x86_64-w64-mingw32-
else ifeq ($(ARCH),x86)
CROSS = i686-w64-mingw32-
else ifneq ($(ARCH),host)
$(error ARCH must be x64, x86 or host)
endif
OUT = build/$(ARCH)
TLS = mbedtls-3.6.8
LIB = build/$(TLS)
HASH = bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
CRYPTO = aes bignum bignum_core bignum_mod bignum_mod_raw constant_time des dhm md5 platform platform_util
CRYPTO += asn1parse asn1write block_cipher cipher cipher_wrap ecdh ecdsa ecp ecp_curves ecp_curves_new gcm md oid pk pk_ecc pk_wrap pkparse rsa rsa_alt_helpers sha256 sha512 ssl_ciphersuites ssl_client ssl_msg ssl_tls ssl_tls12_client x509 x509_crt
CORE = $(addprefix $(OUT)/,$(addsuffix .o,$(CRYPTO) auth rfb))
CPPFLAGS = -Isrc -I$(LIB)/include -DMBEDTLS_CONFIG_FILE='"crypto_config.h"' -MMD -MP
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra -Wpedantic
ifneq ($(ARCH),host)
CPPFLAGS += -D_WIN32_WINNT=0x0601 -DWINVER=0x0601 -DUNICODE -D_UNICODE -DNOMINMAX
LDFLAGS = -static -s -Wl,--nxcompat,--dynamicbase,--major-subsystem-version,6,--minor-subsystem-version,1
LDLIBS = -lws2_32 -lbcrypt -lgdi32 -lcomctl32 -ladvapi32
endif
APP = $(OUT)/HarborVNC.exe
.PHONY: all test package dsm-test
all: $(APP)
$(LIB)/.ready: build/$(TLS).tar.bz2
	echo "$(HASH)  $<" | sha256sum -c -
	tar --no-same-owner -xjf $< -C build
	touch $@
build/$(TLS).tar.bz2:
	mkdir -p build
	curl --fail --location https://github.com/Mbed-TLS/mbedtls/releases/download/$(TLS)/$(TLS).tar.bz2 -o $@.part
	mv $@.part $@
$(OUT):
	mkdir -p $@
$(OUT)/%.o: src/%.cpp $(LIB)/.ready | $(OUT)
	$(CROSS)g++ $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@
$(OUT)/%.o: tests/%.cpp $(LIB)/.ready | $(OUT)
	$(CROSS)g++ $(CPPFLAGS) $(CXXFLAGS) -c $< -o $@
$(OUT)/%.o: $(LIB)/.ready | $(OUT)
	$(CROSS)gcc $(CPPFLAGS) -Os -c $(LIB)/library/$*.c -o $@
$(OUT)/res.o: src/app.rc src/app.manifest src/ids.h | $(OUT)
	$(CROSS)windres -Isrc $< $@
$(APP): $(CORE) $(OUT)/history.o $(OUT)/tray.o $(OUT)/viewer.o $(OUT)/network.o $(OUT)/dsm.o $(OUT)/res.o
	$(CROSS)g++ $(LDFLAGS) -mwindows -municode $^ $(LDLIBS) -o $@
test:
	$(MAKE) ARCH=host build/host/tests
	build/host/tests
$(OUT)/tests: $(CORE) $(OUT)/history.o $(OUT)/tests.o
	g++ $^ -o $@
dsm-test: $(OUT)/plugin_test.exe
$(OUT)/plugin_test.exe: $(CORE) $(OUT)/dsm.o $(OUT)/plugin_test.o
	$(CROSS)g++ $(LDFLAGS) $^ $(LDLIBS) -o $@
package: $(APP)
	mkdir -p dist/$(ARCH)
	cp $(APP) README.md dist/$(ARCH)/
	cp $(LIB)/LICENSE dist/$(ARCH)/MbedTLS-LICENSE.txt
	cd dist/$(ARCH) && zip -q -9 ../HarborVNC-$(ARCH).zip HarborVNC.exe README.md MbedTLS-LICENSE.txt
-include $(wildcard $(OUT)/*.d)
