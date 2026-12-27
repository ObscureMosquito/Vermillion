CC := clang
ARCHS := -arch arm64 -arch arm64e -arch x86_64
I386_SDK ?= $(HOME)/Developer/SDKs/MacOSX10.9.sdk
KEXT_SRC := ../kext/Vermillion
ARM64ASM := $(KEXT_SRC)/platform/arm64/arm64asm/arm64asm
X86ASM := $(KEXT_SRC)/platform/x86_64/x86asm/x86asm
CFLAGS := -O2 -Wall -fvisibility=hidden -mmacosx-version-min=10.7 -I$(KEXT_SRC)
ARM_CFLAGS := -Xarch_arm64 -mmacosx-version-min=11.0 -Xarch_arm64e -mmacosx-version-min=11.0
LDFLAGS := -dynamiclib -install_name /Library/Vermillion/libvrmhook.dylib -Wl,-dead_strip
SRCS := hook.c hook_arm64.c hook_x86.c translated.c patch.c relay.c image.c message.c message_stub.S $(ARM64ASM).c $(X86ASM).c
HDRS := $(wildcard *.h) $(ARM64ASM).h $(X86ASM).h
OUT := libvrmhook.dylib

$(OUT): $(SRCS) $(HDRS)
	$(CC) $(ARCHS) $(CFLAGS) $(ARM_CFLAGS) $(LDFLAGS) -o $(OUT).modern $(SRCS)
	$(CC) -arch i386 -isysroot $(I386_SDK) $(CFLAGS) $(LDFLAGS) -o $(OUT).i386 $(SRCS)
	lipo -create $(OUT).modern $(OUT).i386 -output $(OUT)
	rm -f $(OUT).modern $(OUT).i386
	codesign -f -s - $(OUT)

clean:
	rm -f $(OUT) $(OUT).modern $(OUT).i386
