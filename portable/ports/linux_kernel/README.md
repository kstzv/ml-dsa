# Linux Kernel Port

The commands below assume that the Linux kernel source tree is available in the directory linux/.

## Overview

This is a port of the ML-DSA implementation to the Linux kernel and a description of the process of building and adding this implementation ML-DSA to the Linux kernel

## Directory Layout

	-**lib/**
		-**crypto/**
			-**ml_dsa/**

## Integration

For integration, you need to create a corresponding directory in the Linux kernel tree at a specific location and copy the implementation files: there:

		mkdir -p linux/lib/crypto/ml_dsa
		
		cp portable/src/*.c linux/lib/crypto/ml_dsa/
		cp portable/src/*.h linux/lib/crypto/ml_dsa/
		
		cp portable/ports/linux_kernel/*.c linux/lib/crypto/ml_dsa/
		cp portable/ports/linux_kernel/*.h linux/lib/crypto/ml_dsa/
		cp portable/ports/linux_kernel/Makefile linux/lib/crypto/ml_dsa/
		cp portable/ports/linux_kernel/Kconfig linux/lib/crypto/ml_dsa/
		cp portable/ports/linux_kernel/README.md linux/lib/crypto/ml_dsa/

In the file

		linux/lib/crypto/Makefile 
		
you should add

		obj-$(CONFIG_ML_DSA_KSTZV) += ml_dsa/
		
In the file

		linux/lib/crypto/Kconfig
		
you should add

		source "lib/crypto/ml_dsa/Kconfig"

## Build

Configure the kernel:

		cd linux
		make menuconfig
		
Search for the configuration symbol using `/`:

		ML_DSA_KSTZV
		
Enable it as built-in (`Y`).
		
And then execute the following command:

		make -j$(nproc)
		
## Installation

Build and install the configured kernel following
the procedure appropriate for your Linux distribution.

Reboot into the newly installed kernel.

## Verification

Verify that ML-DSA support is enabled:

		grep ML_DSA .config
		
## Remove the port

Remove the directory:

        lib/crypto/ml_dsa/

Remove the following line from:

        lib/crypto/Makefile

        obj-$(CONFIG_ML_DSA_KSTZV) += ml_dsa/

Remove the following line from:

        lib/crypto/Kconfig

        source "lib/crypto/ml_dsa/Kconfig"

Rebuild the kernel.

## Notes

When compiling code against this port, ensure that:

- the compiler include path contains `lib/crypto/ml_dsa`;
- the `LINUX_KERNEL` preprocessor macro is defined.

These settings select the Linux kernel platform layer and allow the shared implementation to include the correct platform-specific abstractions.
