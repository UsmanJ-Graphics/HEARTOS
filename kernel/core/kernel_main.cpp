#include "logger.hpp"

extern "C" void kmain()
{
    Log::init();

    Log::info("HeartKernel entered.");
    Log::info("64-bit execution is active.");
    Log::hex("Kernel stack", 0x1F0000);
    Log::hex("VGA framebuffer", 0xB8000);
    Log::info("Kernel initialization complete.");
    Log::info("Entering idle loop.");

    for (;;)
        asm volatile("hlt");
}
