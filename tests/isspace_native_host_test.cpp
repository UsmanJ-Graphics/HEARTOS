// Optional Linux x86-64 execution check for the generated, pointer-free stub.
// This never loads or executes a PE file. The test page is RW, then RX (W^X).
#include "kernel/process/winapi_compat.hpp"
#include <cstdint>
#include <cstdio>
#include <sys/mman.h>

int main()
{
    using namespace Process::WinAPI;
    void* page = mmap(nullptr, STUB_PAGE_SIZE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED)
        return std::perror("mmap"), 1;
    auto* bytes = static_cast<uint8_t*>(page);
    if (!build_stub_page(bytes, STUB_PAGE_SIZE) ||
        mprotect(page, STUB_PAGE_SIZE, PROT_READ | PROT_EXEC) != 0)
    {
        munmap(page, STUB_PAGE_SIZE);
        return std::fputs("FAIL: prepare synthetic stub page\n", stderr), 1;
    }
    // Use a 64-bit carrier deliberately to verify ignored upper DWORD bits.
    using Stub = int (__attribute__((ms_abi)) *)(uint64_t);
    const auto call = reinterpret_cast<Stub>(bytes + CRT_ISSPACE_OFFSET);
    bool ok = true;
    for (uint32_t value = 0; value < 256; ++value)
    {
        const int expected = ((value >= 9 && value <= 13) || value == 32) ? 8 : 0;
        if (call(value) != expected || call(0xDEAD000000000000ULL | value) != expected)
            ok = false;
    }
    const uint64_t invalid[] = {0xFFFFFFFFULL, 256, 0x80000000ULL,
                                0x80000009ULL, 0xFFFFFFFEULL};
    for (uint64_t value : invalid)
        if (call(value) != 0)
            ok = false;
    munmap(page, STUB_PAGE_SIZE);
    if (!ok)
        return std::fputs("FAIL: synthetic isspace execution\n", stderr), 1;
    std::puts("PASS: synthetic Win64 isspace (all 256 bytes, dirty upper DWORD, EOF and invalid integers)");
    return 0;
}
