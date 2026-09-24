#include "logger.hpp"
#include <stddef.h>

static_assert(sizeof(HeartOSBootInfo) == 192,
              "HeartOSBootInfo ABI v2 size changed");
static_assert(offsetof(HeartOSBootInfo, stack_base) == 160,
              "Assembly stack offset changed");
static_assert(offsetof(HeartOSBootInfo, stack_size) == 168,
              "Assembly stack-size offset changed");

extern "C" HeartOSBootInfo heartos_bios_boot_info = {
    HEARTOS_BOOT_MAGIC,
    HEARTOS_BOOT_VERSION,
    sizeof(HeartOSBootInfo),
    HEARTOS_BOOT_PROTOCOL_BIOS,
    0,

    {0, 0, 0, 0, 0, 0},

    0,
    0,
    0,
    0,
    0,

    0,
    0,

    0x10000,
    0x4000,
    0x10000,
    0,
    0,
    0,
    0,

    0x1E0000,
    0x10000,

    {0, 0, 0, 0}
};

extern "C" void kmain(HeartOSBootInfo* boot)
{
    const bool valid =
        boot &&
        boot->magic == HEARTOS_BOOT_MAGIC &&
        boot->version >= HEARTOS_BOOT_VERSION &&
        boot->size >= sizeof(HeartOSBootInfo) &&
        (boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_BIOS ||
         boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI);

    if (!valid)
        boot = nullptr;

    Log::init(boot);

    Log::info("HeartKernel entered.");
    Log::info("64-bit execution is active.");

    if (boot && boot->boot_protocol == HEARTOS_BOOT_PROTOCOL_UEFI)
    {
        Log::info("UEFI boot handoff accepted.");
        Log::hex("Kernel physical base", boot->kernel_base);
        Log::hex("Boot memory map", boot->memory_map);
        Log::hex("GOP framebuffer", boot->framebuffer.base);
        Log::hex("ACPI RSDP", boot->rsdp);
    }
    else
    {
        Log::info("BIOS/Legacy boot handoff accepted.");
        Log::hex("Kernel physical base", 0x10000);
        Log::hex("VGA text memory", 0xB8000);
    }

    Log::hex("Kernel stack top",
             boot && boot->stack_size
                 ? boot->stack_base + boot->stack_size
                 : 0x1F0000);

    Log::info("Kernel initialization complete.");
    Log::info("Entering idle loop.");

    for (;;)
        asm volatile("hlt");
}
