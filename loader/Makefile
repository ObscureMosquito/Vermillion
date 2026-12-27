CC       := clang
ARCHS    := -arch arm64 -arch arm64e -arch x86_64
I386_SDK ?= $(HOME)/Developer/SDKs/MacOSX10.9.sdk
CFLAGS   := -O2 -Wall -fvisibility=hidden -mmacosx-version-min=10.7 -I../kext/Vermillion/platform/shared/loader
LDFLAGS  := -dynamiclib -install_name /Library/Vermillion/loader.dylib
OUT      := loader.dylib

$(OUT): loader.c ../kext/Vermillion/platform/shared/loader/loader.h
	$(CC) $(ARCHS) $(CFLAGS) $(LDFLAGS) -o $(OUT).modern loader.c
	$(CC) -arch i386 -isysroot $(I386_SDK) $(CFLAGS) $(LDFLAGS) -o $(OUT).i386 loader.c
	lipo -create $(OUT).modern $(OUT).i386 -output $(OUT)
	rm -f $(OUT).modern $(OUT).i386
	codesign -f -s - $(OUT)

clean:
	rm -f $(OUT) $(OUT).modern $(OUT).i386
