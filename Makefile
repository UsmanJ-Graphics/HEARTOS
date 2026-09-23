NASM     := nasm
CC       := gcc
CXX      := g++
LD       := ld
OBJCOPY  := objcopy
QEMU     := qemu-system-x86_64

BUILD    := build
IMAGE    := $(BUILD)/heartos.img

CFLAGS   := -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mno-red-zone -m64 -O2 -Wall -Wextra
CXXFLAGS := $(CFLAGS) -fno-exceptions -fno-rtti

LDFLAGS  := -nostdlib -z max-page-size=0x1000 -T kernel/linker.ld

.PHONY: all clean run check

all: $(IMAGE)


$(BUILD):
	mkdir -p $(BUILD)


# ============================================================
# Stage 1
# ============================================================

$(BUILD)/stage1.bin: boot/HeartBoot/stage1/boot.asm | $(BUILD)
	$(NASM) -f bin $< -o $@
	@test "$$(stat -c%s $@)" -eq 512


# ============================================================
# Stage 2
# ============================================================

$(BUILD)/stage2.bin: \
	boot/HeartBoot/stage2/stage2.asm \
	boot/HeartBoot/stage2/gdt.asm \
	boot/HeartBoot/stage2/paging.asm \
	boot/HeartBoot/stage2/long_mode.asm | $(BUILD)

	$(NASM) -Iboot/HeartBoot/stage2/ -f bin \
		boot/HeartBoot/stage2/stage2.asm -o $@


# ============================================================
# Kernel Entry
# ============================================================

$(BUILD)/kernel_entry.o: kernel/core/kernel_entry.asm | $(BUILD)
	$(NASM) -f elf64 $< -o $@


# ============================================================
# Kernel C++
# ============================================================

$(BUILD)/kernel_main.o: kernel/core/kernel_main.cpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@


# ============================================================
# Kernel ELF
# ============================================================

$(BUILD)/kernel.elf: \
	$(BUILD)/kernel_entry.o \
	$(BUILD)/kernel_main.o \
	kernel/linker.ld | $(BUILD)

	$(LD) $(LDFLAGS) -o $@ \
		$(BUILD)/kernel_entry.o \
		$(BUILD)/kernel_main.o


# ============================================================
# Kernel Binary
# ============================================================

$(BUILD)/kernel.bin: $(BUILD)/kernel.elf | $(BUILD)
	$(OBJCOPY) -O binary $< $@
	@test "$$(stat -c%s $@)" -le 16384


# ============================================================
# Pad Stage 2 to 32 sectors = 16 KiB
# ============================================================

$(BUILD)/stage2.padded: $(BUILD)/stage2.bin | $(BUILD)
	@size=$$(stat -c%s $<); \
	if [ $$size -gt 16384 ]; then \
		echo "ERROR: Stage 2 is larger than 32 sectors (16 KiB)"; \
		exit 1; \
	fi; \
	cp $< $@; \
	dd if=/dev/zero bs=1 count=$$((16384-$$size)) >> $@ 2>/dev/null


# ============================================================
# Pad Kernel to 32 sectors = 16 KiB
# ============================================================

$(BUILD)/kernel.padded: $(BUILD)/kernel.bin | $(BUILD)
	@size=$$(stat -c%s $<); \
	if [ $$size -gt 16384 ]; then \
		echo "ERROR: Kernel is larger than 32 sectors (16 KiB)"; \
		exit 1; \
	fi; \
	cp $< $@; \
	dd if=/dev/zero bs=1 count=$$((16384-$$size)) >> $@ 2>/dev/null


# ============================================================
# Build HeartOS Disk Image
# ============================================================

$(IMAGE): \
	$(BUILD)/stage1.bin \
	$(BUILD)/stage2.padded \
	$(BUILD)/kernel.padded | $(BUILD)

	cat \
		$(BUILD)/stage1.bin \
		$(BUILD)/stage2.padded \
		$(BUILD)/kernel.padded \
		> $@

	@echo "========================================"
	@echo "        HeartOS Image Built"
	@echo "========================================"
	@ls -lh $@


# ============================================================
# Check Build
# ============================================================

check: $(IMAGE)

	@echo "========================================"
	@echo "          HeartOS Build Check"
	@echo "========================================"

	@echo "Stage 1: $$(stat -c%s $(BUILD)/stage1.bin) bytes"
	@echo "Stage 2: $$(stat -c%s $(BUILD)/stage2.bin) bytes"
	@echo "Kernel : $$(stat -c%s $(BUILD)/kernel.bin) bytes"
	@echo "Image  : $$(stat -c%s $(IMAGE)) bytes"

	@echo "========================================"


# ============================================================
# Run QEMU
# ============================================================

run: $(IMAGE)

	$(QEMU) -drive format=raw,file=$(IMAGE)


# ============================================================
# Clean
# ============================================================

clean:

	rm -rf $(BUILD)