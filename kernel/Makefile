# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 me-invents

ifneq ($(KERNELRELEASE),)
# $(call probe-hdr,header-relpath,extended-regex,MACRO_NAME)
probe-hdr = $(if $(shell grep -Eqz '$(2)' $(srctree)/$(1) 2>/dev/null && echo y),-D$(3))

compat-flags := \
	$(call probe-hdr,include/net/udp_tunnel.h,setup_udp_tunnel_sock[^;]*struct sock \*,HAVE_SETUP_UDP_TUNNEL_SOCK_SK) \
	$(call probe-hdr,include/net/udp_tunnel.h,udp_tunnel_xmit_skb[^;]*ipcb_flags,HAVE_UDP_TUNNEL_XMIT_IPCB_FLAGS) \
	$(call probe-hdr,include/linux/base64.h,BASE64_STD,HAVE_BASE64_VARIANT)

TUNSTAR_VERSION_FILE := $(firstword $(wildcard $(src)/../VERSION $(src)/../../VERSION))
TUNSTAR_VERSION ?= $(if $(TUNSTAR_VERSION_FILE),$(strip $(file < $(TUNSTAR_VERSION_FILE))))

ccflags-y += $(compat-flags) -DTUNSTAR_VERSION=\"$(TUNSTAR_VERSION)\"
endif

obj-m += tunstar.o

tunstar-y := \
            main.o \
            rtnl.o genl.o \
            adapter.o udp_channel.o \
            peer.o peer_table.o \
            session.o handshake.o keepalive.o \
            crypto.o \
            flow_rx.o flow_tx.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)

# Check whether kbuild supports separate out-of-tree build directory (MO=, Linux 6.13+)
HAS_MO := $(shell grep -q 'KBUILD_EXTMOD_OUTPUT' $(KDIR)/Makefile 2>/dev/null && echo yes)

.PHONY: all clean load unload

all:
	@mkdir -p $(PWD)/build
ifneq ($(HAS_MO),)
	$(MAKE) -C $(KDIR) M=$(PWD) MO=$(PWD)/build modules
else
	@cp -f $(PWD)/*.c $(PWD)/*.h $(PWD)/Makefile $(PWD)/build/
	$(MAKE) -C $(KDIR) M=$(PWD)/build modules
endif

clean:
ifneq ($(HAS_MO),)
	$(MAKE) -C $(KDIR) M=$(PWD) MO=$(PWD)/build clean
endif
	rm -rf $(PWD)/build

load:
	sudo modprobe -a udp_tunnel libcurve25519
	-sudo modprobe -a -q libchacha chacha-x86_64 curve25519-x86_64
	sudo insmod ./build/tunstar.ko

unload:
	sudo rmmod tunstar

