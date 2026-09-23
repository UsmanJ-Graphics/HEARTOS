extern "C" void kmain()
{
    volatile unsigned short* vga =
        reinterpret_cast<volatile unsigned short*>(0xB8000);

    const char* text = "HeartOS Kernel Online - HeartKernel initialized.";

    // Clear enough of the visible text area for the first message.
    for (int i = 0; i < 80 * 25; ++i)
        vga[i] = 0x0720;

    for (int i = 0; text[i] != '\0'; ++i)
        vga[i] = static_cast<unsigned short>(0x0F00 | text[i]);

    for (;;)
        asm volatile("hlt");
}
