ARCH:=x86_64
ROOT?=../../../../
OUT?=$(ROOT)/build/uefi
EFI_INC?=/usr/include/efi
EFI_LIB?=/usr/lib
CC:=gcc
LD:=ld
OBJCOPY:=objcopy
NASM:=nasm
CFLAGS:=-I$(EFI_INC) -I$(EFI_INC)/$(ARCH) -I$(ROOT)/include -fpic -ffreestanding -fno-stack-protector -fno-stack-check -fshort-wchar -mno-red-zone -maccumulate-outgoing-args -DEFI_FUNCTION_WRAPPER -Wall -Wextra
LDFLAGS:=-nostdlib -znocombreloc -T$(EFI_LIB)/elf_$(ARCH)_efi.lds -shared -Bsymbolic -L$(EFI_LIB)
.PHONY:all check-deps clean
all:check-deps $(OUT)/BOOTX64.EFI
check-deps:
	test -f $(EFI_INC)/efi.h && \
	test -f $(EFI_LIB)/elf_$(ARCH)_efi.lds && \
	test -f $(EFI_LIB)/crt0-efi-$(ARCH).o && \
	test -f $(EFI_LIB)/libefi.a && \
	test -f $(EFI_LIB)/libgnuefi.a || { echo 'Missing GNU-EFI files. Install: sudo apt install build-essential gcc g++ binutils nasm make gnu-efi qemu-system-x86 ovmf mtools dosfstools gdisk'; exit 1; }
$(OUT):; mkdir -p $@
$(OUT)/loader.o:loader.c $(ROOT)/include/heartos_boot.h|$(OUT); $(CC) $(CFLAGS) -c $< -o $@
$(OUT)/handoff.o:handoff.asm|$(OUT); $(NASM) -f elf64 $< -o $@
$(OUT)/loader.so:$(OUT)/loader.o $(OUT)/handoff.o; $(LD) $(LDFLAGS) $(EFI_LIB)/crt0-efi-$(ARCH).o $(OUT)/loader.o $(OUT)/handoff.o -o $@ -lefi -lgnuefi
$(OUT)/BOOTX64.EFI:$(OUT)/loader.so; $(OBJCOPY) -j .text -j .sdata -j .data -j .rodata -j .dynamic -j .dynsym -j .rel -j .rela -j .reloc -j '.rel*' -j '.rela*' --output-target=efi-app-$(ARCH) --subsystem=10 $< $@
clean:; rm -f $(OUT)/loader.o $(OUT)/handoff.o $(OUT)/loader.so $(OUT)/BOOTX64.EFI