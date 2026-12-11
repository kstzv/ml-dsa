obj-m += ml_dsa_api_test.o

ccflags-y += -DLINUX_KERNEL
ccflags-y += -I$(srctree)/lib/crypto/ml_dsa

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean
