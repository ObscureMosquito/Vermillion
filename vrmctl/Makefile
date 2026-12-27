CC      := clang
ARCHS   := -arch arm64 -arch x86_64
CFLAGS  := -O2 -Wall -mmacosx-version-min=10.7 -I../kext/Vermillion/shared
LDFLAGS := -framework CoreFoundation -Xarch_x86_64 -Wl,-ld_classic
OUT     := vrmctl

$(OUT): vrmctl.c ../kext/Vermillion/shared/vrmformat.h
	$(CC) $(ARCHS) $(CFLAGS) -o $(OUT) vrmctl.c $(LDFLAGS)

clean:
	rm -f $(OUT)
