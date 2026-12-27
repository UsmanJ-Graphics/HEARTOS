NASM:=nasm
CC:=gcc
CXX:=g++
LD:=ld
OBJCOPY:=objcopy
QEMU:=qemu-system-x86_64
PYTHON?=python3
HOST_TRIPLE := $(shell $(CXX) -dumpmachine 2>/dev/null)
ifeq ($(strip $(HOST_TRIPLE)),)
HOST_TRIPLE := unknown-toolchain
endif
BUILD ?= build-$(HOST_TRIPLE)
IMAGE:=$(BUILD)/heartos.img

CFLAGS := -Iinclude -ffreestanding -fno-stack-protector -fno-pic -fno-pie -mno-red-zone -m64 -O2 -Wall -Wextra -mno-sse -mno-sse2 -mno-mmx -mno-80387 -mgeneral-regs-only
CXXFLAGS:=$(CFLAGS) -fno-exceptions -fno-rtti -fno-use-cxa-atexit
USER_CFLAGS:=$(CFLAGS) -mcmodel=large -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables
USER_CXXFLAGS:=$(USER_CFLAGS) -fno-exceptions -fno-rtti -fno-use-cxa-atexit
# Opt-in only: the QEMU q35 RTC is explicitly configured as UTC.
ifeq ($(QEMU_UTC_RTC),1)
CXXFLAGS += -DHEARTOS_QEMU_UTC_RTC
endif
ifeq ($(IDT_SELF_TEST),1)
CXXFLAGS += -DHEARTOS_IDT_SELF_TEST
endif
ifeq ($(AHCI_WRITE_SELF_TEST),1)
CXXFLAGS += -DHEARTOS_AHCI_WRITE_SELF_TEST
endif
ifeq ($(FAT32_WRITE_SELF_TEST),1)
CXXFLAGS += -DHEARTOS_FAT32_WRITE_SELF_TEST -DHEARTOS_AHCI_WRITE_SELF_TEST
endif
LDFLAGS:=-nostdlib -z max-page-size=0x1000 -T kernel/linker.ld
UEFI_KERNEL_LDFLAGS:=-nostdlib -z max-page-size=0x1000 -T kernel/uefi_linker.ld

OVMF_CODE?=/usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS?=/usr/share/OVMF/OVMF_VARS_4M.fd
UEFI_DIR:=$(BUILD)/esp
UEFI_APP:=$(UEFI_DIR)/EFI/BOOT/BOOTX64.EFI
UEFI_KERNEL:=$(UEFI_DIR)/EFI/HEARTOS/kernel.elf
UEFI_USB_IMAGE:=$(BUILD)/heartos-uefi-usb.img
AHCI_TEST_DISK:=$(BUILD)/heartos-ahci-test.img
AHCI_LAUNCHER_DISK:=$(BUILD)/heartos-launcher-test.img

.PHONY: all bios uefi usb-image run run-vga run-uefi run-uefi-existing-test-disk require-existing-test-disk clean check test prepare-ahci-test-disk prepare-ahci-launcher-disk test-filesystem test-fat32-copy test-elf64 test-pe64 test-pe-loader test-winapi-compat test-virtual-query-layout test-virtual-query test-virtual-protect test-user-realloc test-vfs-seek test-memory test-nx-permissions test-user-process-policy test-virtual-memory test-shell-path test-shell-hai check-shell-hai-production test-shell-config test-shell-config-persist test-elf64-disk test-valve-manager test-valve-authorization test-heart-state-machine test-heart-instincts test-heart-protection-flow test-heart-ai test-heart-ai-model-bounds test-heart-ai-bridge heart-ai-bridge-freestanding test-heart-ai-training train-heart-ai test-cpu-accounting test-telemetry-sample test-gui-transition test-reproducible-fixtures test-pe-iat-permissions test-capability-probe test-overwrite-pointer-probe test-syscall-buffer-probe test-heart-self-test-history test-ring3-selftest-code

all: bios uefi

bios: $(IMAGE)

uefi: $(BUILD)/uefi/BOOTX64.EFI $(BUILD)/kernel.elf
	mkdir -p $(UEFI_DIR)/EFI/BOOT $(UEFI_DIR)/EFI/HEARTOS
	$(PYTHON) scripts/stage_uefi.py $(BUILD)/uefi/BOOTX64.EFI $(UEFI_APP) $(BUILD)/kernel.elf $(UEFI_KERNEL)

usb-image: uefi
	bash scripts/create-uefi-image.sh $(UEFI_USB_IMAGE) $(UEFI_DIR)

$(BUILD):
	mkdir -p $@

$(BUILD)/stage1.bin: boot/HeartBoot/stage1/boot.asm | $(BUILD)
	$(NASM) -f bin $< -o $@
	test "$$(stat -c%s $@)" -eq 512

$(BUILD)/stage2.bin: boot/HeartBoot/stage2/stage2.asm boot/HeartBoot/stage2/gdt.asm boot/HeartBoot/stage2/paging.asm boot/HeartBoot/stage2/long_mode.asm | $(BUILD)
	$(NASM) -Iboot/HeartBoot/stage2/ -f bin $< -o $@

$(BUILD)/kernel_entry.o: kernel/core/kernel_entry.asm | $(BUILD)
	$(NASM) -f elf64 $< -o $@

$(BUILD)/kernel_main.o: kernel/core/kernel_main.cpp kernel/core/logger.hpp kernel/core/shell.hpp kernel/cpu/segments.hpp kernel/cpu/user_mode.hpp kernel/interrupts/interrupts.hpp kernel/drivers/keyboard.hpp kernel/drivers/mouse.hpp kernel/drivers/pci.hpp kernel/drivers/ahci.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp kernel/memory/heap.hpp kernel/memory/virtual.hpp kernel/process/scheduler.hpp kernel/process/process.hpp kernel/process/pe_loader.hpp kernel/ipc/message_queue.hpp kernel/filesystem/vfs.hpp kernel/filesystem/partition_table.hpp kernel/filesystem/fat32.hpp kernel/security/valve_manager.hpp kernel/heart/state_machine.hpp kernel/heart/instincts.hpp kernel/telemetry/cpu_accounting.hpp include/heartos_ipc.h include/heartos_boot.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/kernel_main_uefi.o: kernel/core/kernel_main.cpp kernel/core/logger.hpp kernel/core/shell.hpp kernel/cpu/segments.hpp kernel/cpu/user_mode.hpp kernel/interrupts/interrupts.hpp kernel/drivers/keyboard.hpp kernel/drivers/mouse.hpp kernel/drivers/pci.hpp kernel/drivers/ahci.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp kernel/memory/heap.hpp kernel/memory/virtual.hpp kernel/process/scheduler.hpp kernel/process/process.hpp kernel/process/pe_loader.hpp kernel/process/user_shell.hpp kernel/ipc/message_queue.hpp kernel/filesystem/vfs.hpp kernel/filesystem/partition_table.hpp kernel/filesystem/fat32.hpp kernel/security/valve_manager.hpp kernel/heart/state_machine.hpp kernel/heart/instincts.hpp kernel/telemetry/cpu_accounting.hpp include/heartos_ipc.h include/heartos_boot.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -DHEARTOS_ENABLE_USER_SHELL -c $< -o $@

$(BUILD)/user_shell.o: user/shell/main.c heart/HeartAI/bridge_shell.h user/shell/shell_api.h user/shell/shell_config.h user/shell/cpu_sample.h user/monitor/monitor.h user/gui/desktop.h include/heartos_syscall.h include/heartos_keyboard.h include/heartos_mouse.h include/heartos_ipc.h include/heartos_telemetry.h include/heartos_heart.h | $(BUILD)
	$(CC) $(USER_CFLAGS) -c $< -o $@

$(BUILD)/gui_toolkit.o: user/gui/toolkit.c user/gui/toolkit.h include/heartos_syscall.h include/heartos_keyboard.h include/heartos_telemetry.h | $(BUILD)
	$(CC) $(USER_CFLAGS) -c $< -o $@

$(BUILD)/gui_surface.o: user/gui/surface.c user/gui/surface.h user/gui/toolkit.h include/heartos_syscall.h | $(BUILD)
	$(CC) $(USER_CFLAGS) -c $< -o $@

$(BUILD)/desktop_app.o: user/gui/desktop.c user/gui/desktop.h user/gui/transition.h user/gui/toolkit.h user/monitor/monitor.h user/shell/shell_api.h include/heartos_syscall.h include/heartos_keyboard.h include/heartos_mouse.h | $(BUILD)
	$(CC) $(USER_CFLAGS) -c $< -o $@

$(BUILD)/monitor_app.o: user/monitor/monitor.c user/monitor/monitor.h user/gui/toolkit.h include/heartos_keyboard.h include/heartos_mouse.h include/heartos_telemetry.h | $(BUILD)
	$(CC) $(USER_CFLAGS) -c $< -o $@

HEARTAI_USER_OBJECTS := $(BUILD)/heartai_classifier_user.o $(BUILD)/heartai_bridge_user.o $(BUILD)/heartai_bridge_shell_user.o

$(BUILD)/heartai_classifier_user.o: heart/HeartAI/classifier.cpp heart/HeartAI/classifier.hpp heart/HeartAI/starter_model.hpp $(wildcard heart/HeartAI/trained_model.hpp) | $(BUILD)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $@

$(BUILD)/heartai_bridge_user.o: heart/HeartAI/bridge.cpp heart/HeartAI/bridge.hpp heart/HeartAI/classifier.hpp include/heartos_telemetry.h include/heartos_heart.h | $(BUILD)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $@

$(BUILD)/heartai_bridge_shell_user.o: heart/HeartAI/bridge_shell.cpp heart/HeartAI/bridge_shell.h heart/HeartAI/bridge.hpp include/heartos_telemetry.h include/heartos_heart.h | $(BUILD)
	$(CXX) $(USER_CXXFLAGS) -c $< -o $@

$(BUILD)/user_shell.elf: $(BUILD)/user_shell.o $(BUILD)/gui_toolkit.o $(BUILD)/gui_surface.o $(BUILD)/desktop_app.o $(BUILD)/monitor_app.o $(HEARTAI_USER_OBJECTS) user/shell/linker.ld
	$(LD) -nostdlib -z max-page-size=0x1000 -T user/shell/linker.ld -o $@ $(BUILD)/user_shell.o $(BUILD)/gui_toolkit.o $(BUILD)/gui_surface.o $(BUILD)/desktop_app.o $(BUILD)/monitor_app.o $(HEARTAI_USER_OBJECTS)

$(BUILD)/user_shell.bin: $(BUILD)/user_shell.elf
	$(OBJCOPY) -O binary $< $@

$(BUILD)/user_shell_blob.o: $(BUILD)/user_shell.bin
	cd $(BUILD) && $(OBJCOPY) -I binary -O elf64-x86-64 -B i386:x86-64 user_shell.bin user_shell_blob.o

$(BUILD)/segments.o: kernel/cpu/segments.cpp kernel/cpu/segments.hpp kernel/process/scheduler.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/user_mode.o: kernel/cpu/user_mode.cpp kernel/cpu/user_mode.hpp kernel/cpu/segments.hpp kernel/core/logger.hpp kernel/interrupts/interrupts.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp kernel/memory/virtual.hpp kernel/process/scheduler.hpp kernel/syscall/syscall.hpp kernel/heart/self_test_history.hpp kernel/heart/state_machine.hpp include/heartos_syscall.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/syscall.o: kernel/syscall/syscall.cpp kernel/syscall/syscall.hpp kernel/process/crt_console.hpp kernel/process/crt_format.hpp kernel/process/crt_input.hpp kernel/time/rtc_utc.hpp kernel/core/logger.hpp kernel/interrupts/interrupts.hpp kernel/memory/virtual.hpp kernel/memory/physical.hpp kernel/drivers/serial.hpp kernel/drivers/vga.hpp kernel/drivers/keyboard.hpp kernel/drivers/mouse.hpp kernel/process/scheduler.hpp kernel/process/process.hpp kernel/process/winapi_compat.hpp kernel/process/winapi_codepage.hpp kernel/process/elf_loader.hpp kernel/process/pe_loader.hpp kernel/security/authorization.hpp kernel/security/valve_manager.hpp kernel/heart/state_machine.hpp kernel/heart/instincts.hpp kernel/telemetry/cpu_accounting.hpp kernel/ipc/message_queue.hpp kernel/filesystem/vfs.hpp kernel/filesystem/fat32.hpp include/heartos_syscall.h include/heartos_keyboard.h include/heartos_mouse.h include/heartos_ipc.h include/heartos_telemetry.h include/heartos_heart.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/user_mode_entry.o: kernel/cpu/user_mode.asm | $(BUILD)
	$(NASM) -f elf64 $< -o $@

$(BUILD)/shell.o: kernel/core/shell.cpp kernel/core/shell.hpp kernel/drivers/keyboard.hpp kernel/drivers/serial.hpp kernel/drivers/vga.hpp kernel/interrupts/interrupts.hpp kernel/memory/physical.hpp kernel/process/scheduler.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/interrupts.o: kernel/interrupts/interrupts.cpp kernel/interrupts/interrupts.hpp kernel/drivers/serial.hpp kernel/drivers/keyboard.hpp kernel/drivers/mouse.hpp kernel/process/scheduler.hpp kernel/process/process.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp kernel/heart/instincts.hpp kernel/heart/state_machine.hpp kernel/telemetry/cpu_accounting.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/physical.o: kernel/memory/physical.cpp kernel/memory/physical.hpp kernel/memory/critical_section.hpp kernel/memory/phys_access.hpp include/heartos_boot.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/heap.o: kernel/memory/heap.cpp kernel/memory/heap.hpp kernel/memory/physical.hpp kernel/memory/critical_section.hpp kernel/memory/phys_access.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/virtual.o: kernel/memory/virtual.cpp kernel/memory/virtual.hpp kernel/memory/phys_access.hpp kernel/memory/user_permissions.hpp kernel/memory/nx.hpp kernel/memory/physical.hpp kernel/memory/critical_section.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/isr.o: kernel/interrupts/isr.asm | $(BUILD)
	$(NASM) -f elf64 $< -o $@

$(BUILD)/logger.o: kernel/core/logger.cpp kernel/core/logger.hpp kernel/drivers/vga.hpp kernel/drivers/serial.hpp include/heartos_boot.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/vga.o: kernel/drivers/vga.cpp kernel/drivers/vga.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp include/heartos_boot.h include/heartos_syscall.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/ahci.o: kernel/drivers/ahci.cpp kernel/drivers/ahci.hpp kernel/drivers/pci.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp kernel/memory/virtual.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/pci.o: kernel/drivers/pci.cpp kernel/drivers/pci.hpp kernel/drivers/io.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/serial.o: kernel/drivers/serial.cpp kernel/drivers/serial.hpp kernel/drivers/io.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/keyboard.o: kernel/drivers/keyboard.cpp kernel/drivers/keyboard.hpp kernel/drivers/io.hpp kernel/interrupts/interrupts.hpp include/heartos_keyboard.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/mouse.o: kernel/drivers/mouse.cpp kernel/drivers/mouse.hpp kernel/drivers/io.hpp kernel/interrupts/interrupts.hpp include/heartos_mouse.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/scheduler.o: kernel/process/scheduler.cpp kernel/process/scheduler.hpp kernel/memory/heap.hpp kernel/memory/virtual.hpp kernel/cpu/segments.hpp kernel/interrupts/interrupts.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/process.o: kernel/process/process.cpp kernel/process/crt_input.hpp kernel/process/process.hpp kernel/process/user_process_policy.hpp kernel/process/scheduler.hpp kernel/memory/virtual.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp kernel/cpu/user_mode.hpp kernel/interrupts/interrupts.hpp kernel/syscall/syscall.hpp kernel/core/logger.hpp kernel/ipc/message_queue.hpp kernel/filesystem/vfs.hpp kernel/security/capabilities.hpp include/heartos_ipc.h include/heartos_syscall.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/elf64.o: kernel/process/elf64.cpp kernel/process/elf64.hpp kernel/memory/user_permissions.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/pe64.o: kernel/process/pe64.cpp kernel/process/pe64.hpp kernel/memory/user_permissions.hpp kernel/process/winapi_compat.hpp kernel/process/crt_file_stubs.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/pe_loader.o: kernel/process/pe_loader.cpp kernel/process/pe_loader.hpp kernel/process/pe64.hpp kernel/process/winapi_compat.hpp kernel/process/process.hpp kernel/filesystem/vfs.hpp kernel/memory/phys_access.hpp kernel/memory/physical.hpp kernel/memory/virtual.hpp kernel/memory/user_permissions.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/elf_loader.o: kernel/process/elf_loader.cpp kernel/process/elf_loader.hpp kernel/process/elf64.hpp kernel/process/process.hpp kernel/core/logger.hpp kernel/filesystem/vfs.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp kernel/memory/virtual.hpp kernel/memory/user_permissions.hpp include/heartos_syscall.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/valve_manager.o: kernel/security/valve_manager.cpp kernel/security/valve_manager.hpp kernel/security/capabilities.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/authorization.o: kernel/security/authorization.cpp kernel/security/authorization.hpp kernel/security/valve_manager.hpp kernel/security/capabilities.hpp kernel/heart/state_machine.hpp kernel/drivers/keyboard.hpp kernel/drivers/serial.hpp kernel/drivers/vga.hpp kernel/process/scheduler.hpp kernel/process/process.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/heart_state_machine.o: kernel/heart/state_machine.cpp kernel/heart/state_machine.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/heart_instincts.o: kernel/heart/instincts.cpp kernel/heart/instincts.hpp kernel/heart/state_machine.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/heart_instincts_host_test: tests/heart_instincts_host_test.cpp kernel/heart/instincts.cpp kernel/heart/state_machine.cpp kernel/heart/instincts.hpp kernel/heart/state_machine.hpp kernel/security/valve_manager.cpp kernel/security/valve_manager.hpp kernel/security/capabilities.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/heart_instincts_host_test.cpp kernel/heart/instincts.cpp kernel/heart/state_machine.cpp kernel/security/valve_manager.cpp -o $@

test-heart-instincts: $(BUILD)/heart_instincts_host_test
	$(BUILD)/heart_instincts_host_test

# Observation -> Heart state -> ValveManager policy. Host-only: no interrupts,
# scheduler, PIT termination, or ring-3 execution.
$(BUILD)/heart_protection_flow_host_test: tests/heart_protection_flow_host_test.cpp kernel/heart/instincts.cpp kernel/heart/state_machine.cpp kernel/heart/instincts.hpp kernel/heart/state_machine.hpp kernel/security/valve_manager.cpp kernel/security/valve_manager.hpp kernel/security/capabilities.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/heart_protection_flow_host_test.cpp kernel/heart/instincts.cpp kernel/heart/state_machine.cpp kernel/security/valve_manager.cpp -o $@

test-heart-protection-flow: $(BUILD)/heart_protection_flow_host_test
	$(BUILD)/heart_protection_flow_host_test

$(BUILD)/valve_manager_host_test: tests/valve_manager_host_test.cpp kernel/security/valve_manager.cpp kernel/security/valve_manager.hpp kernel/security/capabilities.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/valve_manager_host_test.cpp kernel/security/valve_manager.cpp -o $@

$(BUILD)/heart_state_machine_host_test: tests/heart_state_machine_host_test.cpp kernel/heart/state_machine.cpp kernel/heart/state_machine.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/heart_state_machine_host_test.cpp kernel/heart/state_machine.cpp -o $@

test-heart-state-machine: $(BUILD)/heart_state_machine_host_test
	$(BUILD)/heart_state_machine_host_test

# Host test of the boot self-test's Heart history seed/restore helper, linked
# against the real state machine. It does not run the syscall dispatcher.
$(BUILD)/heart_self_test_history_host_test: tests/heart_self_test_history_host_test.cpp kernel/heart/self_test_history.hpp kernel/heart/state_machine.cpp kernel/heart/state_machine.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/heart_self_test_history_host_test.cpp kernel/heart/state_machine.cpp -o $@

test-heart-self-test-history: $(BUILD)/heart_self_test_history_host_test
	$(BUILD)/heart_self_test_history_host_test

# Static host check of the boot ring-3 syscall self-test code and its handler
# checks (user_mode.cpp / syscall.cpp / isr.asm). Does not run ring-3 code or
# the dispatcher; the kernel boot self-test is what exercises them.
test-ring3-selftest-code:
	$(PYTHON) tests/ring3_selftest_code_test.py

$(BUILD)/heart_ai_host_test: tests/heart_ai_host_test.cpp heart/HeartAI/classifier.cpp heart/HeartAI/classifier.hpp heart/HeartAI/starter_model.hpp $(wildcard heart/HeartAI/trained_model.hpp) | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/heart_ai_host_test.cpp heart/HeartAI/classifier.cpp -o $@

test-heart-ai: $(BUILD)/heart_ai_host_test test-heart-ai-model-bounds
	$(BUILD)/heart_ai_host_test

# Boundary models at the +/-8000 weight limit: classifier.cpp is rebuilt with a
# fixture model (host-only HEARTAI_TEST_MODEL_HEADER seam) and the exact score
# is checked; a model one unit past the limit must fail to compile.
HEARTAI_BOUNDS_CXX = $(CXX) -std=c++17 -O2 -Wall -Wextra -I.
HEARTAI_BOUNDS_DEPS = tests/heart_ai_bounds_test.cpp heart/HeartAI/classifier.cpp heart/HeartAI/classifier.hpp | $(BUILD)

$(BUILD)/heart_ai_bounds_max: $(HEARTAI_BOUNDS_DEPS) tests/heart_ai_models/model_max.hpp
	$(HEARTAI_BOUNDS_CXX) '-DHEARTAI_TEST_MODEL_HEADER="tests/heart_ai_models/model_max.hpp"' '-DFEATURES={1000,1000,1000,1000,1000,1000}' -DEXPECT_SCORE=2248000 tests/heart_ai_bounds_test.cpp heart/HeartAI/classifier.cpp -o $@

$(BUILD)/heart_ai_bounds_min: $(HEARTAI_BOUNDS_DEPS) tests/heart_ai_models/model_min.hpp
	$(HEARTAI_BOUNDS_CXX) '-DHEARTAI_TEST_MODEL_HEADER="tests/heart_ai_models/model_min.hpp"' '-DFEATURES={1000,1000,1000,1000,1000,1000}' -DEXPECT_SCORE=-2248000 tests/heart_ai_bounds_test.cpp heart/HeartAI/classifier.cpp -o $@

$(BUILD)/heart_ai_bounds_round: $(HEARTAI_BOUNDS_DEPS) tests/heart_ai_models/model_round.hpp
	$(HEARTAI_BOUNDS_CXX) '-DHEARTAI_TEST_MODEL_HEADER="tests/heart_ai_models/model_round.hpp"' '-DFEATURES={1,0,0,0,0,0}' -DEXPECT_SCORE=0 tests/heart_ai_bounds_test.cpp heart/HeartAI/classifier.cpp -o $@

test-heart-ai-model-bounds: $(BUILD)/heart_ai_bounds_max $(BUILD)/heart_ai_bounds_min $(BUILD)/heart_ai_bounds_round tests/heart_ai_models/model_over.hpp
	$(BUILD)/heart_ai_bounds_max
	$(BUILD)/heart_ai_bounds_min
	$(BUILD)/heart_ai_bounds_round
	@if $(HEARTAI_BOUNDS_CXX) '-DHEARTAI_TEST_MODEL_HEADER="tests/heart_ai_models/model_over.hpp"' -fsyntax-only heart/HeartAI/classifier.cpp > $(BUILD)/heart_ai_model_over.log 2>&1; then echo "FAIL: out-of-range model compiled"; exit 1; fi; \
	grep -q "outside the supported" $(BUILD)/heart_ai_model_over.log || { echo "FAIL: wrong compile error"; cat $(BUILD)/heart_ai_model_over.log; exit 1; }; \
	echo "PASS: model one unit past the weight limit is rejected at compile time"

$(BUILD)/heart_ai_bridge_host_test: tests/heart_ai_bridge_test.cpp heart/HeartAI/bridge.cpp heart/HeartAI/bridge.hpp heart/HeartAI/classifier.cpp heart/HeartAI/classifier.hpp heart/HeartAI/starter_model.hpp include/heartos_telemetry.h include/heartos_heart.h $(wildcard heart/HeartAI/trained_model.hpp) | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/heart_ai_bridge_test.cpp heart/HeartAI/bridge.cpp heart/HeartAI/classifier.cpp -o $@

test-heart-ai-bridge: $(BUILD)/heart_ai_bridge_host_test
	$(BUILD)/heart_ai_bridge_host_test

# Compile-only check with the kernel's freestanding flags; not linked into the kernel.
heart-ai-bridge-freestanding: | $(BUILD)
	$(CXX) $(CXXFLAGS) -c heart/HeartAI/classifier.cpp -o $(BUILD)/heart_ai_classifier_fs.o
	$(CXX) $(CXXFLAGS) -c heart/HeartAI/bridge.cpp -o $(BUILD)/heart_ai_bridge_fs.o
	$(CXX) $(CXXFLAGS) -c heart/HeartAI/bridge_shell.cpp -o $(BUILD)/heart_ai_bridge_shell_fs.o

test-heart-ai-training:
	$(PYTHON) tests/heart_ai_training_test.py

HEARTAI_DATA?=
train-heart-ai:
	@if [ -z "$(HEARTAI_DATA)" ]; then echo "Set HEARTAI_DATA to a labeled CSV path."; exit 2; fi
	$(PYTHON) tools/train_heart_ai.py "$(HEARTAI_DATA)" --output heart/HeartAI/trained_model.hpp

test-valve-manager: $(BUILD)/valve_manager_host_test
	$(BUILD)/valve_manager_host_test

# Links the REAL kernel/security/authorization.cpp, valve_manager.cpp and
# heart/state_machine.cpp; the test supplies only keyboard/console/scheduler/
# process boundary stubs. It never executes privileged instructions (the fake
# keyboard always delivers a key). Host coverage only, not QEMU evidence.
$(BUILD)/valve_authorization_host_test: tests/valve_authorization_host_test.cpp kernel/security/authorization.cpp kernel/security/authorization.hpp kernel/security/valve_manager.cpp kernel/security/valve_manager.hpp kernel/security/capabilities.hpp kernel/heart/state_machine.cpp kernel/heart/state_machine.hpp kernel/drivers/keyboard.hpp kernel/drivers/serial.hpp kernel/drivers/vga.hpp kernel/process/scheduler.hpp kernel/process/process.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/valve_authorization_host_test.cpp kernel/security/authorization.cpp kernel/security/valve_manager.cpp kernel/heart/state_machine.cpp -o $@

test-valve-authorization: $(BUILD)/valve_authorization_host_test
	$(BUILD)/valve_authorization_host_test

$(BUILD)/message_queue.o: kernel/ipc/message_queue.cpp kernel/ipc/message_queue.hpp include/heartos_ipc.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/vfs.o: kernel/filesystem/vfs.cpp kernel/filesystem/vfs.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/partition_table.o: kernel/filesystem/partition_table.cpp kernel/filesystem/partition_table.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/fat32.o: kernel/filesystem/fat32.cpp kernel/filesystem/fat32.hpp kernel/filesystem/vfs.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/user_shell_loader.o: kernel/process/user_shell.cpp kernel/process/user_shell.hpp kernel/process/process.hpp kernel/core/logger.hpp kernel/memory/physical.hpp kernel/memory/phys_access.hpp kernel/memory/virtual.hpp kernel/memory/user_permissions.hpp kernel/security/capabilities.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c kernel/process/user_shell.cpp -o $@

$(BUILD)/HELLO.ELF: scripts/build_hello_elf.py | $(BUILD)
	$(PYTHON) scripts/build_hello_elf.py $@

$(BUILD)/PROBE.ELF: scripts/build_syscall_probe_elf.py | $(BUILD)
	$(PYTHON) scripts/build_syscall_probe_elf.py $@

$(BUILD)/CAPTEST.ELF: scripts/build_capability_probe_elf.py | $(BUILD)
	$(PYTHON) scripts/build_capability_probe_elf.py $@

$(BUILD)/BADWRITE.ELF: scripts/build_overwrite_pointer_probe_elf.py | $(BUILD)
	$(PYTHON) scripts/build_overwrite_pointer_probe_elf.py $@

$(BUILD)/BADPTR.ELF: scripts/build_syscall_buffer_probe_elf.py | $(BUILD)
	$(PYTHON) scripts/build_syscall_buffer_probe_elf.py $@

$(BUILD)/context_switch.o: kernel/process/context_switch.S | $(BUILD)
	$(CC) -c $< -o $@

$(BUILD)/cpu_accounting.o: kernel/telemetry/cpu_accounting.cpp kernel/telemetry/cpu_accounting.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

KERNEL_COMMON_OBJECTS := $(BUILD)/kernel_entry.o $(BUILD)/segments.o $(BUILD)/user_mode.o $(BUILD)/user_mode_entry.o $(BUILD)/syscall.o $(BUILD)/shell.o $(BUILD)/interrupts.o $(BUILD)/isr.o $(BUILD)/physical.o $(BUILD)/heap.o $(BUILD)/virtual.o $(BUILD)/scheduler.o $(BUILD)/process.o $(BUILD)/win64_unwind.o $(BUILD)/win64_phase19.o $(BUILD)/win64_gui.o $(BUILD)/win64_gui_font.o $(BUILD)/elf64.o $(BUILD)/pe64.o $(BUILD)/winapi_compat.o $(BUILD)/pe_loader.o $(BUILD)/elf_loader.o $(BUILD)/valve_manager.o $(BUILD)/authorization.o $(BUILD)/heart_state_machine.o $(BUILD)/heart_instincts.o $(BUILD)/cpu_accounting.o $(BUILD)/message_queue.o $(BUILD)/vfs.o $(BUILD)/partition_table.o $(BUILD)/fat32.o $(BUILD)/context_switch.o $(BUILD)/logger.o $(BUILD)/vga.o $(BUILD)/serial.o $(BUILD)/keyboard.o $(BUILD)/mouse.o $(BUILD)/pci.o $(BUILD)/ahci.o

$(BUILD)/kernel.elf: $(BUILD)/kernel_main_uefi.o $(KERNEL_COMMON_OBJECTS) $(BUILD)/user_shell_blob.o $(BUILD)/user_shell_loader.o kernel/uefi_linker.ld | $(BUILD)
	$(LD) $(UEFI_KERNEL_LDFLAGS) -o $@ $(BUILD)/kernel_main_uefi.o $(KERNEL_COMMON_OBJECTS) $(BUILD)/user_shell_blob.o $(BUILD)/user_shell_loader.o

$(BUILD)/kernel_bios.elf: $(BUILD)/kernel_main.o $(KERNEL_COMMON_OBJECTS) kernel/linker.ld | $(BUILD)
	$(LD) $(LDFLAGS) -o $@ $(BUILD)/kernel_main.o $(KERNEL_COMMON_OBJECTS)

$(BUILD)/kernel.bin: $(BUILD)/kernel_bios.elf | $(BUILD)
	$(OBJCOPY) -O binary $< $@

$(BUILD)/stage2.padded: $(BUILD)/stage2.bin | $(BUILD)
	size=$$(stat -c%s $<); test $$size -le 16384; cp $< $@; dd if=/dev/zero bs=1 count=$$((16384-size)) >> $@ 2>/dev/null

$(BUILD)/kernel.padded: $(BUILD)/kernel.bin | $(BUILD)
	size=$$(stat -c%s $<); test $$size -le 16384; cp $< $@; dd if=/dev/zero bs=1 count=$$((16384-size)) >> $@ 2>/dev/null

$(IMAGE): $(BUILD)/stage1.bin $(BUILD)/stage2.padded $(BUILD)/kernel.padded | $(BUILD)
	cat $^ > $@
	echo "Built $@"
	ls -lh $@

$(BUILD)/uefi/BOOTX64.EFI: boot/HeartBoot/uefi/x86_64/loader.c include/heartos_boot.h
	$(MAKE) -C boot/HeartBoot/uefi/x86_64 ROOT=../../../../ OUT=$(abspath $(BUILD)/uefi)

prepare-ahci-test-disk: | $(BUILD)
	$(PYTHON) scripts/create_ahci_test_disk.py $(AHCI_TEST_DISK)

$(BUILD)/HELLO.EXE: scripts/build_hello_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/MEMTEST.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --expect-command-line 'C:\memtest.exe marker-123'

$(BUILD)/LOWBASE.EXE: scripts/build_lowbase_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/REALLOC.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --realloc-suite

$(BUILD)/ATOMTEST.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --atom-suite

$(BUILD)/TLSTEST.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --tls-suite

$(BUILD)/CRITSECT.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --critical-section-suite

$(BUILD)/STRTEST.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --crt-string-suite

$(BUILD)/DBCSTEST.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --dbcs-suite

$(BUILD)/WIDETEST.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --wide-char-suite

$(BUILD)/MODULETEST.EXE: scripts/build_memory_api_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --module-test

$(BUILD)/VIRTUALQUERY.EXE: scripts/build_virtualquery_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --virtualquery-suite

$(BUILD)/VPROTECT.EXE: scripts/build_vprotect_pe64.py | $(BUILD)
	$(PYTHON) $< $@ --vprotect-suite

$(BUILD)/TERMTEST.EXE: scripts/build_terminate_process_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/TLSREJ.EXE: scripts/build_static_tls_reject_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/LOCTEST.EXE: scripts/build_crt_locale_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/TLSINIT.EXE: scripts/build_static_tls_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/CLOCKTST.EXE: scripts/build_clock_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/CRTTEST.EXE: scripts/build_crt_startup_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/COUTTEST.EXE: scripts/build_crt_console_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/CINTEST.EXE: scripts/build_crt_input_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/LINETEST.EXE: scripts/build_crt_line_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/FILETEST.EXE: scripts/build_crt_file_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/EXTTEST.EXE: scripts/build_crt_ext_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/P18TEST.EXE: scripts/build_phase18_pe64.py | $(BUILD)
	$(PYTHON) $< $@

$(BUILD)/P19TEST.EXE: scripts/build_phase19_pe64.py | $(BUILD)
	$(PYTHON) $< $@

prepare-ahci-launcher-disk: $(BUILD)/HELLO.ELF $(BUILD)/PROBE.ELF $(BUILD)/CAPTEST.ELF $(BUILD)/HELLO.EXE $(BUILD)/MEMTEST.EXE $(BUILD)/BADWRITE.ELF $(BUILD)/BADPTR.ELF $(BUILD)/LOWBASE.EXE $(BUILD)/REALLOC.EXE $(BUILD)/ATOMTEST.EXE $(BUILD)/TLSTEST.EXE $(BUILD)/CRITSECT.EXE $(BUILD)/STRTEST.EXE $(BUILD)/DBCSTEST.EXE $(BUILD)/WIDETEST.EXE $(BUILD)/MODULETEST.EXE $(BUILD)/VIRTUALQUERY.EXE $(BUILD)/VPROTECT.EXE $(BUILD)/TERMTEST.EXE $(BUILD)/TLSREJ.EXE $(BUILD)/LOCTEST.EXE $(BUILD)/TLSINIT.EXE $(BUILD)/CLOCKTST.EXE $(BUILD)/CRTTEST.EXE $(BUILD)/COUTTEST.EXE $(BUILD)/CINTEST.EXE $(BUILD)/LINETEST.EXE $(BUILD)/FILETEST.EXE $(BUILD)/EXTTEST.EXE $(BUILD)/P18TEST.EXE $(BUILD)/P19TEST.EXE phase20-fixtures | $(BUILD)
	$(PYTHON) scripts/create_ahci_test_disk.py $(AHCI_LAUNCHER_DISK) $(BUILD)/HELLO.ELF $(BUILD)/PROBE.ELF $(BUILD)/CAPTEST.ELF $(BUILD)/HELLO.EXE $(BUILD)/MEMTEST.EXE $(BUILD)/BADWRITE.ELF $(BUILD)/BADPTR.ELF $(BUILD)/LOWBASE.EXE $(BUILD)/REALLOC.EXE $(BUILD)/ATOMTEST.EXE $(BUILD)/TLSTEST.EXE $(BUILD)/CRITSECT.EXE $(BUILD)/STRTEST.EXE $(BUILD)/DBCSTEST.EXE $(BUILD)/WIDETEST.EXE $(BUILD)/MODULETEST.EXE $(BUILD)/VIRTUALQUERY.EXE $(BUILD)/VPROTECT.EXE $(BUILD)/TERMTEST.EXE $(BUILD)/TLSREJ.EXE $(BUILD)/LOCTEST.EXE $(BUILD)/TLSINIT.EXE $(BUILD)/CLOCKTST.EXE $(BUILD)/CRTTEST.EXE $(BUILD)/COUTTEST.EXE $(BUILD)/CINTEST.EXE $(BUILD)/LINETEST.EXE $(BUILD)/FILETEST.EXE $(BUILD)/EXTTEST.EXE $(BUILD)/P18TEST.EXE $(BUILD)/P19TEST.EXE $(BUILD)/phase20-fixtures/P20TEST.EXE $(BUILD)/phase20-fixtures/WINTST.EXE $(BUILD)/phase20-fixtures/MSGTEST.EXE $(BUILD)/phase20-fixtures/INPUTGUI.EXE $(BUILD)/phase20-fixtures/GDITEST.EXE $(BUILD)/phase20-fixtures/TEXTGUI.EXE $(BUILD)/phase20-fixtures/CTRLTEST.EXE $(BUILD)/phase20-fixtures/DLGTEST.EXE $(BUILD)/phase20-fixtures/CLIPTEST.EXE $(BUILD)/phase20-fixtures/MULTIWIN.EXE $(BUILD)/phase20-fixtures/WINPAD.EXE

$(BUILD)/fat32_path_host_test: tests/fat32_path_host_test.cpp kernel/filesystem/fat32.cpp kernel/filesystem/vfs.cpp kernel/filesystem/fat32.hpp kernel/filesystem/vfs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. \
		tests/fat32_path_host_test.cpp kernel/filesystem/fat32.cpp \
		kernel/filesystem/vfs.cpp -o $@

$(BUILD)/fat32_copy_host_test: tests/fat32_copy_host_test.cpp kernel/filesystem/fat32.cpp kernel/filesystem/vfs.cpp kernel/filesystem/fat32.hpp kernel/filesystem/vfs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. \
		tests/fat32_copy_host_test.cpp kernel/filesystem/fat32.cpp \
		kernel/filesystem/vfs.cpp -o $@

test-fat32-copy: $(BUILD)/fat32_copy_host_test prepare-ahci-test-disk
	$(BUILD)/fat32_copy_host_test $(AHCI_TEST_DISK)

$(BUILD)/elf64_host_test: tests/elf64_host_test.cpp kernel/process/elf64.cpp kernel/process/elf64.hpp kernel/memory/user_permissions.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. \
		tests/elf64_host_test.cpp kernel/process/elf64.cpp -o $@

test-elf64: $(BUILD)/elf64_host_test
	$(BUILD)/elf64_host_test

$(BUILD)/pe64_host_test: tests/pe64_host_test.cpp kernel/process/pe64.cpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/pe64.hpp kernel/process/crt_file_stubs.hpp kernel/process/crt_ext_stubs.hpp kernel/process/phase18_stubs.hpp kernel/process/phase19_stubs.hpp kernel/process/phase20_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $< kernel/process/pe64.cpp kernel/process/winapi_compat.cpp -o $@

test-pe64: $(BUILD)/pe64_host_test
	$(BUILD)/pe64_host_test

$(BUILD)/pe_loader_host_test: tests/pe_loader_host_test.cpp kernel/process/pe_loader.cpp kernel/process/pe64.cpp kernel/process/win64_phase19.cpp kernel/filesystem/vfs.cpp kernel/memory/virtual.cpp kernel/memory/physical.cpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/pe64.hpp kernel/process/crt_file_stubs.hpp kernel/process/crt_ext_stubs.hpp kernel/process/phase18_stubs.hpp kernel/process/phase19_stubs.hpp kernel/process/phase20_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. \
		tests/pe_loader_host_test.cpp kernel/process/pe_loader.cpp \
		kernel/process/pe64.cpp kernel/process/win64_phase19.cpp \
		kernel/process/winapi_compat.cpp \
		kernel/filesystem/vfs.cpp kernel/memory/virtual.cpp \
		kernel/memory/physical.cpp -o $@

test-pe-loader: $(BUILD)/pe_loader_host_test
	$(BUILD)/pe_loader_host_test

$(BUILD)/winapi_compat_host_test: tests/winapi_compat_host_test.cpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/pe64.hpp kernel/process/crt_file_stubs.hpp kernel/process/crt_ext_stubs.hpp kernel/process/phase18_stubs.hpp kernel/process/phase19_stubs.hpp kernel/process/phase20_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $< kernel/process/winapi_compat.cpp -o $@

test-winapi-compat: $(BUILD)/winapi_compat_host_test
	$(BUILD)/winapi_compat_host_test

$(BUILD)/virtual_query_layout_host_test: tests/virtual_query_layout_host_test.cpp kernel/process/virtual_query.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $< -o $@

test-virtual-query-layout: $(BUILD)/virtual_query_layout_host_test
	$(BUILD)/virtual_query_layout_host_test

$(BUILD)/virtual_query_host_test: tests/virtual_query_host_test.cpp kernel/process/process.cpp kernel/process/process.hpp kernel/process/win64_unwind.cpp kernel/process/win64_phase19.cpp kernel/ipc/message_queue.cpp kernel/filesystem/vfs.cpp kernel/memory/virtual.cpp kernel/memory/virtual.hpp kernel/memory/physical.cpp kernel/memory/physical.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -DHEARTOS_SCHEDULER_HOST_TEST -I. \
		tests/virtual_query_host_test.cpp kernel/process/process.cpp kernel/process/win64_unwind.cpp kernel/process/win64_phase19.cpp \
		kernel/ipc/message_queue.cpp kernel/filesystem/vfs.cpp \
		kernel/memory/virtual.cpp kernel/memory/physical.cpp -o $@

test-virtual-query: $(BUILD)/virtual_query_host_test
	$(BUILD)/virtual_query_host_test

$(BUILD)/virtual_protect_host_test: tests/virtual_protect_host_test.cpp kernel/process/process.cpp kernel/process/process.hpp kernel/process/virtual_query.hpp kernel/process/win64_unwind.cpp kernel/process/win64_phase19.cpp kernel/ipc/message_queue.cpp kernel/filesystem/vfs.cpp kernel/memory/virtual.cpp kernel/memory/virtual.hpp kernel/memory/physical.cpp kernel/memory/physical.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -DHEARTOS_SCHEDULER_HOST_TEST -I. \
		tests/virtual_protect_host_test.cpp kernel/process/process.cpp kernel/process/win64_unwind.cpp kernel/process/win64_phase19.cpp \
		kernel/ipc/message_queue.cpp kernel/filesystem/vfs.cpp \
		kernel/memory/virtual.cpp kernel/memory/physical.cpp -o $@

test-virtual-protect: $(BUILD)/virtual_protect_host_test
	$(BUILD)/virtual_protect_host_test

$(BUILD)/user_realloc_host_test: tests/user_realloc_host_test.cpp kernel/process/process.cpp kernel/process/process.hpp kernel/process/win64_unwind.cpp kernel/process/win64_phase19.cpp kernel/ipc/message_queue.cpp kernel/filesystem/vfs.cpp kernel/memory/virtual.cpp kernel/memory/virtual.hpp kernel/memory/physical.cpp kernel/memory/physical.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -DHEARTOS_SCHEDULER_HOST_TEST -I. \
		tests/user_realloc_host_test.cpp kernel/process/process.cpp kernel/process/win64_unwind.cpp kernel/process/win64_phase19.cpp \
		kernel/ipc/message_queue.cpp kernel/filesystem/vfs.cpp \
		kernel/memory/virtual.cpp kernel/memory/physical.cpp -o $@

test-user-realloc: $(BUILD)/user_realloc_host_test
	$(BUILD)/user_realloc_host_test

$(BUILD)/local_atom_host_test: tests/local_atom_host_test.cpp kernel/process/process.cpp kernel/process/process.hpp kernel/process/win64_unwind.cpp kernel/process/win64_phase19.cpp kernel/ipc/message_queue.cpp kernel/filesystem/vfs.cpp kernel/memory/virtual.cpp kernel/memory/virtual.hpp kernel/memory/physical.cpp kernel/memory/physical.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -DHEARTOS_SCHEDULER_HOST_TEST -I. \
		tests/local_atom_host_test.cpp kernel/process/process.cpp kernel/process/win64_unwind.cpp kernel/process/win64_phase19.cpp \
		kernel/ipc/message_queue.cpp kernel/filesystem/vfs.cpp \
		kernel/memory/virtual.cpp kernel/memory/physical.cpp -o $@

test-local-atom: $(BUILD)/local_atom_host_test
	$(BUILD)/local_atom_host_test

$(BUILD)/vfs_seek_host_test: tests/vfs_seek_host_test.cpp kernel/filesystem/vfs.cpp kernel/filesystem/vfs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. \
		tests/vfs_seek_host_test.cpp kernel/filesystem/vfs.cpp -o $@

test-vfs-seek: $(BUILD)/vfs_seek_host_test
	$(BUILD)/vfs_seek_host_test

$(BUILD)/memory_host_test: tests/memory_host_test.cpp kernel/memory/physical.cpp kernel/memory/heap.cpp kernel/memory/physical.hpp kernel/memory/heap.hpp kernel/memory/critical_section.hpp kernel/memory/phys_access.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. \
		tests/memory_host_test.cpp kernel/memory/physical.cpp kernel/memory/heap.cpp -pthread -o $@

test-memory: $(BUILD)/memory_host_test
	$(BUILD)/memory_host_test

$(BUILD)/nx_permissions_host_test: tests/nx_permissions_host_test.cpp kernel/memory/nx.hpp kernel/memory/user_permissions.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $< -o $@

test-nx-permissions: $(BUILD)/nx_permissions_host_test
	$(BUILD)/nx_permissions_host_test

$(BUILD)/user_process_policy_host_test: tests/user_process_policy_host_test.cpp kernel/process/user_process_policy.hpp kernel/security/capabilities.hpp include/heartos_syscall.h | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $< -o $@

test-user-process-policy: $(BUILD)/user_process_policy_host_test
	$(BUILD)/user_process_policy_host_test

# Runs the real kernel/memory/virtual.cpp page-table code on simulated RAM; the
# hardware-only operations (CR3, INVLPG, CPUID, EFER) are host test hooks.
$(BUILD)/virtual_memory_host_test: tests/virtual_memory_host_test.cpp kernel/memory/virtual.cpp kernel/memory/virtual.hpp kernel/memory/physical.cpp kernel/memory/physical.hpp kernel/memory/critical_section.hpp kernel/memory/phys_access.hpp kernel/memory/nx.hpp kernel/memory/user_permissions.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. \
		tests/virtual_memory_host_test.cpp kernel/memory/virtual.cpp kernel/memory/physical.cpp -o $@

test-virtual-memory: $(BUILD)/virtual_memory_host_test
	$(BUILD)/virtual_memory_host_test

$(BUILD)/elf64_disk_host_test: tests/elf64_disk_host_test.cpp kernel/process/elf64.cpp kernel/process/pe64.cpp kernel/filesystem/fat32.cpp kernel/filesystem/vfs.cpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/pe64.hpp kernel/process/crt_file_stubs.hpp kernel/process/crt_ext_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. \
		tests/elf64_disk_host_test.cpp kernel/process/elf64.cpp \
		kernel/process/pe64.cpp kernel/process/winapi_compat.cpp \
		kernel/filesystem/fat32.cpp kernel/filesystem/vfs.cpp -o $@

test-elf64-disk: $(BUILD)/elf64_disk_host_test prepare-ahci-launcher-disk
	$(BUILD)/elf64_disk_host_test $(AHCI_LAUNCHER_DISK)

HEARTAI_HOST_SOURCES := heart/HeartAI/bridge_shell.cpp heart/HeartAI/bridge.cpp heart/HeartAI/classifier.cpp
HEARTAI_HOST_DEPS := $(HEARTAI_HOST_SOURCES) heart/HeartAI/bridge_shell.h heart/HeartAI/bridge.hpp heart/HeartAI/classifier.hpp heart/HeartAI/starter_model.hpp include/heartos_telemetry.h include/heartos_heart.h $(wildcard heart/HeartAI/trained_model.hpp)

$(BUILD)/heartai_host_objects.a: $(HEARTAI_HOST_DEPS) | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. -c heart/HeartAI/bridge_shell.cpp -o $(BUILD)/heartai_host_bridge_shell.o
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. -c heart/HeartAI/bridge.cpp -o $(BUILD)/heartai_host_bridge.o
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. -c heart/HeartAI/classifier.cpp -o $(BUILD)/heartai_host_classifier.o
	rm -f $@
	ar rcs $@ $(BUILD)/heartai_host_bridge_shell.o $(BUILD)/heartai_host_bridge.o $(BUILD)/heartai_host_classifier.o

# main.c now references the HeartAI bridge, so the shell host tests link it.
$(BUILD)/shell_path_host_test: tests/shell_path_host_test.c user/shell/main.c user/shell/shell_config.h user/shell/cpu_sample.h include/heartos_syscall.h include/heartos_ipc.h include/heartos_telemetry.h include/heartos_heart.h $(BUILD)/heartai_host_objects.a | $(BUILD)
	$(CC) -std=c11 -O2 -Wall -Wextra -D_start=heartos_shell_entry \
		-Iinclude -c $< -o $(BUILD)/shell_path_host_test.o
	$(CXX) -no-pie $(BUILD)/shell_path_host_test.o $(BUILD)/heartai_host_objects.a -o $@

$(BUILD)/shell_hai_host_test: tests/shell_hai_host_test.c user/shell/main.c user/shell/shell_config.h user/shell/cpu_sample.h include/heartos_syscall.h include/heartos_ipc.h include/heartos_telemetry.h include/heartos_heart.h $(BUILD)/heartai_host_objects.a | $(BUILD)
	$(CC) -std=c11 -O2 -Wall -Wextra -DHEARTOS_SHELL_HOST_TEST \
		-D_start=heartos_shell_entry -Iinclude -c $< -o $(BUILD)/shell_hai_host_test.o
	$(CXX) -no-pie $(BUILD)/shell_hai_host_test.o $(BUILD)/heartai_host_objects.a -o $@

test-shell-hai: $(BUILD)/shell_hai_host_test
	$(BUILD)/shell_hai_host_test

# Production check: the freestanding shell object must use the real syscall
# path and contain no host-only test seam or unexpected libc references.
check-shell-hai-production: $(BUILD)/user_shell.o $(HEARTAI_USER_OBJECTS)
	@if nm $(BUILD)/user_shell.o | grep -q heartos_shell_test; then echo "FAIL: host test seam present in production shell"; exit 1; fi
	@if nm -u $(HEARTAI_USER_OBJECTS) | grep -E ' (mem[a-z]+|str[a-z_]+|__stack_chk_fail|__cxa_[a-z_]+|_Unwind_[A-Za-z_]+|__gxx_[a-z_0-9]+|_Zn[wa][a-z]|_GLOBAL_OFFSET_TABLE_)$$'; then echo "FAIL: HeartAI user objects reference libc/C++ runtime symbols"; exit 1; fi
	@echo "PASS: production shell has no host test seam; HeartAI user objects need no libc/C++ runtime"

test-shell-path: $(BUILD)/shell_path_host_test
	$(BUILD)/shell_path_host_test

$(BUILD)/shell_config_host_test: tests/shell_config_host_test.c user/shell/shell_config.h | $(BUILD)
	$(CC) -std=c11 -O2 -Wall -Wextra -Iuser/shell $< -o $@

test-shell-config: $(BUILD)/shell_config_host_test
	$(BUILD)/shell_config_host_test

# Host-only storage check: create+save /HSHELL.CFG in one process, reload it in
# a second process, both on one freshly generated image. Not QEMU evidence.
SHELL_CONFIG_PERSIST_DISK:=$(BUILD)/heartos-shell-config-persist.img

$(BUILD)/shell_config_persist_host_test: tests/shell_config_persist_host_test.cpp user/shell/shell_config.h kernel/filesystem/fat32.cpp kernel/filesystem/vfs.cpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. \
		tests/shell_config_persist_host_test.cpp kernel/filesystem/fat32.cpp \
		kernel/filesystem/vfs.cpp -o $@

test-shell-config-persist: $(BUILD)/shell_config_persist_host_test
	$(PYTHON) scripts/create_ahci_test_disk.py $(SHELL_CONFIG_PERSIST_DISK)
	$(BUILD)/shell_config_persist_host_test save $(SHELL_CONFIG_PERSIST_DISK)
	$(BUILD)/shell_config_persist_host_test reload $(SHELL_CONFIG_PERSIST_DISK)

$(BUILD)/cpu_accounting_host_test: tests/cpu_accounting_host_test.cpp kernel/telemetry/cpu_accounting.cpp kernel/telemetry/cpu_accounting.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $< kernel/telemetry/cpu_accounting.cpp -o $@

test-cpu-accounting: $(BUILD)/cpu_accounting_host_test
	$(BUILD)/cpu_accounting_host_test

# Pure shell CPU-sample helper only; does not run the shell or kernel code.
$(BUILD)/cpu_sample_host_test: tests/cpu_sample_host_test.c user/shell/cpu_sample.h include/heartos_telemetry.h | $(BUILD)
	$(CC) -std=gnu11 -O2 -Wall -Wextra $< -o $@

test-telemetry-sample: $(BUILD)/cpu_sample_host_test
	$(BUILD)/cpu_sample_host_test

$(BUILD)/gui_transition_host_test: tests/gui_transition_host_test.c user/gui/transition.h | $(BUILD)
	$(CC) -std=c11 -O2 -Wall -Wextra $< -o $@

test-gui-transition: $(BUILD)/gui_transition_host_test
	$(BUILD)/gui_transition_host_test

kernel/process/crt_file_stubs.hpp: scripts/crt_file_stubs.S scripts/generate_crt_file_pe64.py
	$(PYTHON) scripts/generate_crt_file_pe64.py $@

.PHONY: test-crt-file-generated
test-crt-file-generated: kernel/process/crt_file_stubs.hpp
	$(PYTHON) scripts/generate_crt_file_pe64.py --check $<

kernel/process/crt_ext_stubs.hpp: scripts/crt_ext_stubs.S scripts/generate_crt_ext_pe64.py
	$(PYTHON) scripts/generate_crt_ext_pe64.py $@

.PHONY: test-crt-ext-generated
test-crt-ext-generated: kernel/process/crt_ext_stubs.hpp
	$(PYTHON) scripts/generate_crt_ext_pe64.py --check $<
test-reproducible-fixtures:
	$(PYTHON) tests/reproducible_fixture_test.py

test-pe-iat-permissions:
	$(PYTHON) tests/pe_iat_permissions_test.py

$(BUILD)/winapi_compat.o: kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/pe64.hpp kernel/process/crt_console_stubs.hpp kernel/process/crt_format_stubs.hpp kernel/process/crt_input_stubs.hpp kernel/process/crt_file_stubs.hpp kernel/process/crt_ext_stubs.hpp kernel/process/phase18_stubs.hpp kernel/process/phase19_stubs.hpp kernel/process/phase20_stubs.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/win64_gui.o: kernel/process/win64_gui.cpp kernel/process/win64_gui.hpp kernel/process/win64_gui_abi.hpp include/heartos_keyboard.h include/heartos_mouse.h include/heartos_syscall.h | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/win64_gui_font.o: kernel/process/win64_gui_font.cpp kernel/process/win64_gui_abi.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

kernel/process/phase20_stubs.hpp: scripts/phase20_user32_stubs.S scripts/phase20_gdi32_stubs.S scripts/generate_phase20_pe64.py
	$(PYTHON) scripts/generate_phase20_pe64.py $@

.PHONY: test-phase20-generated test-phase20-gui phase20-fixtures
test-phase20-generated: kernel/process/phase20_stubs.hpp
	$(PYTHON) scripts/generate_phase20_pe64.py --check $<

phase20-fixtures:
	$(PYTHON) scripts/build_phase20_fixtures.py --out $(BUILD)/phase20-fixtures

$(BUILD)/phase20_gui_host_test: tests/phase20_gui_host_test.cpp kernel/process/win64_gui.cpp kernel/process/win64_gui_font.cpp kernel/process/win64_gui.hpp kernel/process/win64_gui_abi.hpp kernel/process/pe64.cpp kernel/process/pe64.hpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/phase20_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -DHEARTOS_HOST_TEST -I. tests/phase20_gui_host_test.cpp kernel/process/win64_gui.cpp kernel/process/win64_gui_font.cpp kernel/process/pe64.cpp kernel/process/winapi_compat.cpp -o $@

test-phase20-gui: test-phase20-generated $(BUILD)/phase20_gui_host_test
	$(BUILD)/phase20_gui_host_test

$(BUILD)/win64_unwind.o: kernel/process/win64_unwind.cpp kernel/process/win64_unwind.hpp kernel/process/win64_runtime.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/win64_phase19.o: kernel/process/win64_phase19.cpp kernel/process/win64_phase19.hpp kernel/process/win64_peb_teb.hpp kernel/process/win64_runtime.hpp | $(BUILD)
	$(CXX) $(CXXFLAGS) -c $< -o $@

kernel/process/phase19_stubs.hpp: scripts/phase19_stubs.S scripts/generate_phase19_pe64.py
	$(PYTHON) scripts/generate_phase19_pe64.py $@

.PHONY: test-phase19-generated test-phase19-runtime
test-phase19-generated: kernel/process/phase19_stubs.hpp
	$(PYTHON) scripts/generate_phase19_pe64.py --check $<

$(BUILD)/phase19_native.bin: scripts/phase19_stubs.S | $(BUILD)
	as --64 --defsym NATIVE_TEST=1 $< -o $(BUILD)/phase19_native.o
	objcopy -O binary -j .text $(BUILD)/phase19_native.o $@

$(BUILD)/phase19_runtime_host_test: tests/phase19_runtime_host_test.cpp kernel/process/win64_phase19.cpp kernel/process/win64_phase19.hpp kernel/process/win64_runtime.hpp kernel/process/win64_peb_teb.hpp kernel/process/pe64.cpp kernel/process/pe64.hpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/phase19_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/phase19_runtime_host_test.cpp kernel/process/win64_phase19.cpp kernel/process/pe64.cpp kernel/process/winapi_compat.cpp -o $@

test-phase19-runtime: test-phase19-generated $(BUILD)/phase19_native.bin $(BUILD)/phase19_runtime_host_test
	$(BUILD)/phase19_runtime_host_test $(BUILD)/phase19_native.bin

kernel/process/phase18_stubs.hpp: scripts/phase18_stubs.S scripts/generate_phase18_pe64.py
	$(PYTHON) scripts/generate_phase18_pe64.py $@

.PHONY: test-phase18-generated test-phase18-runtime
test-phase18-generated: kernel/process/phase18_stubs.hpp
	$(PYTHON) scripts/generate_phase18_pe64.py --check $<

$(BUILD)/phase18_native.bin: scripts/phase18_stubs.S | $(BUILD)
	as --64 --defsym NATIVE_TEST=1 $< -o $(BUILD)/phase18_native.o
	objcopy -O binary -j .text $(BUILD)/phase18_native.o $@

$(BUILD)/phase18_runtime_host_test: tests/phase18_runtime_host_test.cpp kernel/process/win64_unwind.cpp kernel/process/win64_unwind.hpp kernel/process/win64_runtime.hpp kernel/process/win64_peb_teb.hpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/phase18_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/phase18_runtime_host_test.cpp kernel/process/win64_unwind.cpp kernel/process/winapi_compat.cpp -o $@

test-phase18-runtime: test-phase18-generated $(BUILD)/phase18_native.bin $(BUILD)/phase18_runtime_host_test
	$(BUILD)/phase18_runtime_host_test $(BUILD)/phase18_native.bin

# Host check of the generated CAPTEST.ELF bytes; does not run ring-3 code.
test-capability-probe:
	$(PYTHON) tests/capability_probe_fixture_test.py

# Host check of the generated BADWRITE.ELF bytes and its disk placement; does
# not run ring-3 code or the syscall dispatcher (that needs QEMU).
test-overwrite-pointer-probe:
	$(PYTHON) tests/overwrite_pointer_probe_fixture_test.py

# Host check of the generated BADPTR.ELF bytes and its disk placement; does
# not run ring-3 code or the syscall dispatcher (that needs QEMU).
test-syscall-buffer-probe:
	$(PYTHON) tests/syscall_buffer_probe_fixture_test.py

# Run the existing host regression checks serially. Several filesystem checks
# use disposable disk images under build/, so keep their execution ordered.
test:
	$(MAKE) test-filesystem
	$(MAKE) test-fat32-copy
	$(MAKE) test-elf64
	$(MAKE) test-pe64
	$(MAKE) test-pe-loader
	$(MAKE) test-winapi-compat
	$(MAKE) test-virtual-query-layout
	$(MAKE) test-virtual-query
	$(MAKE) test-virtual-protect
	$(MAKE) test-user-realloc
	$(MAKE) test-local-atom
	$(MAKE) test-vfs-seek
	$(MAKE) test-memory
	$(MAKE) test-nx-permissions
	$(MAKE) test-user-process-policy
	$(MAKE) test-virtual-memory
	$(MAKE) test-shell-path
	$(MAKE) test-shell-hai
	$(MAKE) test-shell-config
	$(MAKE) test-shell-config-persist
	$(MAKE) test-elf64-disk
	$(MAKE) test-valve-manager
	$(MAKE) test-valve-authorization
	$(MAKE) test-heart-state-machine
	$(MAKE) test-heart-self-test-history
	$(MAKE) test-ring3-selftest-code
	$(MAKE) test-heart-instincts
	$(MAKE) test-heart-protection-flow
	$(MAKE) test-heart-ai
	$(MAKE) test-heart-ai-bridge
	$(MAKE) test-heart-ai-training
	$(MAKE) test-cpu-accounting
	$(MAKE) test-telemetry-sample
	$(MAKE) test-gui-transition
	$(MAKE) test-reproducible-fixtures
	$(MAKE) test-pe-iat-permissions
	$(MAKE) test-capability-probe
	$(MAKE) test-overwrite-pointer-probe
	$(MAKE) test-crt-file-generated
	$(MAKE) test-crt-file
	$(MAKE) test-crt-ext-generated
	$(MAKE) test-crt-ext
	$(MAKE) test-phase18-generated
	$(MAKE) test-phase18-runtime
	$(MAKE) test-phase19-generated
	$(MAKE) test-phase19-runtime
	$(MAKE) test-phase20-generated
	$(MAKE) test-phase20-gui
	$(MAKE) test-crt-console
	$(MAKE) test-crt-format
	$(MAKE) test-crt-input
	$(MAKE) test-crt-line
	$(MAKE) test-crt-startup
	$(MAKE) test-crt-locale-c11
	$(MAKE) test-rtc-utc
	$(MAKE) test-syscall-buffer-probe

test-filesystem: $(BUILD)/fat32_path_host_test prepare-ahci-test-disk
	$(BUILD)/fat32_path_host_test $(AHCI_TEST_DISK)

check: $(IMAGE)
	echo "Stage1=$$(stat -c%s $(BUILD)/stage1.bin) Stage2=$$(stat -c%s $(BUILD)/stage2.bin) Kernel=$$(stat -c%s $(BUILD)/kernel.bin) Image=$$(stat -c%s $(IMAGE))"

run: $(IMAGE)
	$(QEMU) -machine pc -drive if=ide,index=0,media=disk,format=raw,file=$(IMAGE) -boot order=c -serial stdio -monitor none

run-vga: $(IMAGE)
	$(QEMU) -machine pc -drive if=ide,index=0,media=disk,format=raw,file=$(IMAGE) -serial null -monitor none

run-uefi: uefi prepare-ahci-launcher-disk
	@test -f "$(OVMF_CODE)" || { echo "OVMF firmware not found: $(OVMF_CODE)"; exit 1; }
	@test -f "$(OVMF_VARS)" || { echo "OVMF VARS not found: $(OVMF_VARS)"; exit 1; }
	@mkdir -p $(BUILD)
	@test -f $(BUILD)/OVMF_VARS_4M.fd || cp $(OVMF_VARS) $(BUILD)/OVMF_VARS_4M.fd
	$(QEMU) -machine q35 -m 512M -rtc base=utc,clock=host \
		-drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
		-drive if=pflash,format=raw,file=$(BUILD)/OVMF_VARS_4M.fd \
		-drive if=none,id=uefiusb,format=raw,file=fat:rw:$(UEFI_DIR) \
		-device qemu-xhci -device usb-storage,drive=uefiusb \
		-drive if=none,id=heartos-sata,format=raw,file=$(AHCI_LAUNCHER_DISK) \
		-device ide-hd,drive=heartos-sata,bus=ide.0 \
		-serial stdio -monitor none

# Relaunch against the disposable disk that already exists, WITHOUT regenerating
# it, so a saved /HSHELL.CFG survives. Use the same BUILD= and *_WRITE_SELF_TEST=
# values as the run that created the image. `make clean` deletes the image.
require-existing-test-disk:
	@test -f "$(AHCI_LAUNCHER_DISK)" || { echo "Missing $(AHCI_LAUNCHER_DISK). Create it once with 'make run-uefi' (same BUILD=/flags), then use this target to reuse it."; exit 1; }

run-uefi-existing-test-disk: require-existing-test-disk uefi
	@test -f "$(OVMF_CODE)" || { echo "OVMF firmware not found: $(OVMF_CODE)"; exit 1; }
	@test -f "$(OVMF_VARS)" || { echo "OVMF VARS not found: $(OVMF_VARS)"; exit 1; }
	@mkdir -p $(BUILD)
	@test -f $(BUILD)/OVMF_VARS_4M.fd || cp $(OVMF_VARS) $(BUILD)/OVMF_VARS_4M.fd
	$(QEMU) -machine q35 -m 512M -rtc base=utc,clock=host \
		-drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
		-drive if=pflash,format=raw,file=$(BUILD)/OVMF_VARS_4M.fd \
		-drive if=none,id=uefiusb,format=raw,file=fat:rw:$(UEFI_DIR) \
		-device qemu-xhci -device usb-storage,drive=uefiusb \
		-drive if=none,id=heartos-sata,format=raw,file=$(AHCI_LAUNCHER_DISK) \
		-device ide-hd,drive=heartos-sata,bus=ide.0 \
		-serial stdio -monitor none

clean:
	rm -rf $(BUILD)

# Deterministic UTC conversion/RTC snapshot and Win64 ABI checks. No host RTC access.
.PHONY: test-rtc-utc
$(BUILD)/rtc_utc_host_test: tests/rtc_utc_host_test.cpp kernel/time/rtc_utc.hpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp include/heartos_syscall.h kernel/process/crt_console_stubs.hpp kernel/process/crt_format_stubs.hpp kernel/process/crt_input_stubs.hpp kernel/process/crt_line_stubs.hpp kernel/process/crt_file_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/rtc_utc_host_test.cpp kernel/process/winapi_compat.cpp -o $@
test-rtc-utc: $(BUILD)/rtc_utc_host_test
	$(BUILD)/rtc_utc_host_test

.PHONY: test-crt-startup
$(BUILD)/crt_startup_host_test: tests/crt_startup_host_test.cpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/crt_console_stubs.hpp kernel/process/crt_format_stubs.hpp kernel/process/crt_input_stubs.hpp kernel/process/crt_line_stubs.hpp kernel/process/crt_file_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $< kernel/process/winapi_compat.cpp -o $@
test-crt-startup: $(BUILD)/crt_startup_host_test
	$(BUILD)/crt_startup_host_test

.PHONY: test-crt-console
$(BUILD)/crt_console_host_test: tests/crt_console_host_test.cpp kernel/process/crt_console.hpp kernel/process/crt_format.hpp kernel/process/crt_input.hpp kernel/process/crt_console_stubs.hpp kernel/process/crt_format_stubs.hpp kernel/process/crt_input_stubs.hpp kernel/process/crt_line_stubs.hpp kernel/process/crt_file_stubs.hpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp include/heartos_syscall.h | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $< kernel/process/winapi_compat.cpp -o $@
test-crt-console: $(BUILD)/crt_console_host_test
	$(BUILD)/crt_console_host_test

$(BUILD)/crt_format_host_test: tests/crt_format_host_test.cpp kernel/process/crt_format.hpp kernel/process/crt_format_stubs.hpp kernel/process/crt_input_stubs.hpp kernel/process/crt_line_stubs.hpp kernel/process/crt_file_stubs.hpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp kernel/process/crt_console_stubs.hpp include/heartos_syscall.h | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/crt_format_host_test.cpp kernel/process/winapi_compat.cpp -o $@
.PHONY: test-crt-format
test-crt-format: $(BUILD)/crt_format_host_test
	$(BUILD)/crt_format_host_test

.PHONY: test-crt-input
$(BUILD)/crt_input_host_test: tests/crt_input_host_test.cpp kernel/process/crt_input.hpp kernel/process/crt_input_stubs.hpp kernel/process/crt_line_stubs.hpp kernel/process/crt_file_stubs.hpp kernel/process/crt_format_stubs.hpp kernel/process/crt_console_stubs.hpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp include/heartos_syscall.h | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/crt_input_host_test.cpp kernel/process/winapi_compat.cpp -o $@
test-crt-input: $(BUILD)/crt_input_host_test
	$(BUILD)/crt_input_host_test

.PHONY: test-crt-line
$(BUILD)/crt_line_host_test: tests/crt_line_host_test.cpp kernel/process/crt_input.hpp kernel/process/crt_line_stubs.hpp kernel/process/crt_file_stubs.hpp kernel/process/crt_input_stubs.hpp kernel/process/crt_format_stubs.hpp kernel/process/crt_console_stubs.hpp kernel/process/winapi_compat.cpp kernel/process/winapi_compat.hpp include/heartos_syscall.h | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/crt_line_host_test.cpp kernel/process/winapi_compat.cpp -o $@
test-crt-line: $(BUILD)/crt_line_host_test
	$(BUILD)/crt_line_host_test

.PHONY: test-crt-file
$(BUILD)/crt_file_native.bin: scripts/crt_file_stubs.S | $(BUILD)
	as --64 --defsym NATIVE_TEST=1 $< -o $(BUILD)/crt_file_native.o
	objcopy -O binary -j .text $(BUILD)/crt_file_native.o $@
$(BUILD)/crt_file_host_test: tests/crt_file_host_test.cpp kernel/process/winapi_compat.cpp kernel/process/crt_file_stubs.hpp kernel/process/crt_console.hpp kernel/process/winapi_compat.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/crt_file_host_test.cpp kernel/process/winapi_compat.cpp -o $@
test-crt-file: test-crt-file-generated $(BUILD)/crt_file_native.bin $(BUILD)/crt_file_host_test
	$(BUILD)/crt_file_host_test $(BUILD)/crt_file_native.bin

.PHONY: test-crt-ext
$(BUILD)/crt_ext_native.bin: scripts/crt_ext_stubs.S | $(BUILD)
	as --64 --defsym NATIVE_TEST=1 $< -o $(BUILD)/crt_ext_native.o
	objcopy -O binary -j .text $(BUILD)/crt_ext_native.o $@
$(BUILD)/crt_ext_host_test: tests/crt_ext_host_test.cpp kernel/process/winapi_compat.cpp kernel/process/crt_ext_stubs.hpp kernel/process/crt_file_stubs.hpp kernel/process/winapi_compat.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. tests/crt_ext_host_test.cpp kernel/process/winapi_compat.cpp -o $@
test-crt-ext: test-crt-ext-generated $(BUILD)/crt_file_native.bin $(BUILD)/crt_ext_native.bin $(BUILD)/crt_ext_host_test
	$(BUILD)/crt_ext_host_test $(BUILD)/crt_file_native.bin $(BUILD)/crt_ext_native.bin

.PHONY: test-crt-locale-c11

test-crt-locale-c11: $(BUILD)/crt_locale_native_host_test
	$(BUILD)/crt_locale_native_host_test

$(BUILD)/crt_locale_native_host_test: tests/crt_locale_native_host_test.cpp kernel/process/winapi_compat.cpp kernel/process/crt_file_stubs.hpp | $(BUILD)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -I. $(filter %.cpp,$^) -o $@
