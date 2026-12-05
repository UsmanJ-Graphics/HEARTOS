// Host test for the pure MSI setup/selection logic in kernel/drivers/pci.hpp.
// Standard library only; no port I/O. This does NOT validate APIC hardware
// delivery or the PCI config-space write sequence -- only layout selection,
// offsets, vector validation and message address/data computation.
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "../kernel/drivers/pci.hpp"

namespace
{
    unsigned long long checks = 0;
    unsigned long long failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++checks;                                                            \
        if (!(cond)) {                                                       \
            ++failures;                                                      \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        }                                                                    \
    } while (0)

    struct Config { uint8_t bytes[256]; };

    bool read_byte(void* context, uint16_t offset, uint8_t* value)
    {
        if (offset > 0xFF || !context || !value) return false;
        *value = static_cast<Config*>(context)->bytes[offset];
        return true;
    }

    Config base_config()
    {
        Config c;
        std::memset(c.bytes, 0, sizeof(c.bytes));
        c.bytes[0x0E] = 0x00;          // header type 0
        c.bytes[0x06] = 0x10;          // status: capabilities list
        c.bytes[0x34] = 0x40;          // capability pointer
        return c;
    }

    // MSI capability at `at`, then optionally chained to the next record.
    void put_msi(Config& c, uint8_t at, bool is64, bool masking, uint8_t next,
                 uint8_t log2_vectors_capable, bool enabled = false)
    {
        c.bytes[at] = 0x05;
        c.bytes[at + 1] = next;
        uint16_t control = static_cast<uint16_t>((log2_vectors_capable & 7U) << 1);
        if (is64) control |= 0x0080;
        if (masking) control |= 0x0100;
        if (enabled) control |= 0x0001;
        c.bytes[at + 2] = static_cast<uint8_t>(control);
        c.bytes[at + 3] = static_cast<uint8_t>(control >> 8);
    }

    void put_msix(Config& c, uint8_t at, uint8_t next, bool enabled)
    {
        c.bytes[at] = 0x11;
        c.bytes[at + 1] = next;
        uint16_t control = 3;                      // 4 entries
        if (enabled) control |= 0x8000;
        c.bytes[at + 2] = static_cast<uint8_t>(control);
        c.bytes[at + 3] = static_cast<uint8_t>(control >> 8);
        // table: BIR 0, offset 0x1000 ; PBA: BIR 0, offset 0x2000
        c.bytes[at + 4] = 0x00; c.bytes[at + 5] = 0x10;
        c.bytes[at + 8] = 0x00; c.bytes[at + 9] = 0x20;
    }

    PCI::Msi::Plan plan_for(Config& c)
    {
        return PCI::Msi::select(PCI::Capabilities::parse(read_byte, &c));
    }

    void test_layouts()
    {
        using PCI::Msi::Reason;
        struct Case { bool is64, masking; uint8_t length, low, high, data, mask; };
        const Case cases[] = {
            {false, false, 10, 0x44, 0,    0x48, 0},
            {true,  false, 14, 0x44, 0x48, 0x4C, 0},
            {false, true,  20, 0x44, 0,    0x48, 0x4C},
            {true,  true,  24, 0x44, 0x48, 0x4C, 0x50},
        };
        for (const Case& k : cases)
        {
            Config c = base_config();
            put_msi(c, 0x40, k.is64, k.masking, 0, 0);
            const PCI::Capabilities::Result r = PCI::Capabilities::parse(read_byte, &c);
            CHECK(r.has_msi);
            CHECK(r.msi.length == k.length);
            const PCI::Msi::Plan p = PCI::Msi::select(r);
            CHECK(p.reason == Reason::Ok);
            CHECK(p.capability_offset == 0x40);
            CHECK(p.control_offset == 0x42);
            CHECK(p.address_low_offset == k.low);
            CHECK(p.address_high_offset == k.high);
            CHECK(p.data_offset == k.data);
            CHECK(p.mask_offset == k.mask);
            CHECK(p.address_64bit == k.is64);
            CHECK(p.per_vector_masking == k.masking);
        }
    }

    void test_vectors_capable_one_to_thirtytwo()
    {
        // Capability may advertise many vectors; plan is still valid (we
        // only ever enable one: MME = 0 is written by enable_msi()).
        for (uint8_t log2 = 0; log2 <= 5; ++log2)
        {
            Config c = base_config();
            put_msi(c, 0x40, true, false, 0, log2);
            const PCI::Msi::Plan p = plan_for(c);
            CHECK(p.reason == PCI::Msi::Reason::Ok);
        }
    }

    void test_rejections()
    {
        using PCI::Msi::Reason;
        {   // no capability list
            Config c = base_config();
            c.bytes[0x06] = 0;
            CHECK(plan_for(c).reason == Reason::NoMsiCapability);
        }
        {   // list present, but no MSI (MSI-X only, not enabled)
            Config c = base_config();
            put_msix(c, 0x40, 0, false);
            CHECK(plan_for(c).reason == Reason::NoMsiCapability);
        }
        {   // MSI + MSI-X present, MSI-X not enabled -> allowed
            Config c = base_config();
            put_msi(c, 0x40, false, false, 0x50, 0);
            put_msix(c, 0x50, 0, false);
            CHECK(plan_for(c).reason == Reason::Ok);
        }
        {   // MSI + MSI-X enabled -> refused, MSI-X never touched
            Config c = base_config();
            put_msi(c, 0x40, false, false, 0x50, 0);
            put_msix(c, 0x50, 0, true);
            CHECK(plan_for(c).reason == Reason::MsixAlreadyEnabled);
        }
        {   // malformed list (pointer below 0x40)
            Config c = base_config();
            c.bytes[0x34] = 0x38;
            CHECK(plan_for(c).reason == Reason::CapabilityListInvalid);
        }
        {   // self-cycle
            Config c = base_config();
            put_msi(c, 0x40, false, false, 0x40, 0);
            CHECK(plan_for(c).reason == Reason::CapabilityListInvalid);
        }
        {   // truncated 64-bit+masking MSI at the end of config space
            Config c = base_config();
            c.bytes[0x34] = 0xF0;
            put_msi(c, 0xF0, true, true, 0, 0);
            CHECK(plan_for(c).reason == Reason::CapabilityListInvalid);
        }
        {   // unreadable config space
            const PCI::Capabilities::Result r = PCI::Capabilities::parse(
                [](void*, uint16_t, uint8_t*) { return false; }, nullptr);
            CHECK(PCI::Msi::select(r).reason == Reason::CapabilityListInvalid);
        }
        {   // hand-built result with an inconsistent length is rejected
            Config c = base_config();
            put_msi(c, 0x40, true, false, 0, 0);
            PCI::Capabilities::Result r = PCI::Capabilities::parse(read_byte, &c);
            r.msi.length = 10;
            CHECK(PCI::Msi::select(r).reason == Reason::UnsupportedLayout);
            r.msi.length = 14;
            r.msi.offset = 0x42;      // not dword aligned
            CHECK(PCI::Msi::select(r).reason == Reason::UnsupportedLayout);
            r.msi.offset = 0x30;      // below capability area
            CHECK(PCI::Msi::select(r).reason == Reason::UnsupportedLayout);
            r.msi.offset = 0xF8;      // would run past 256 bytes
            CHECK(PCI::Msi::select(r).reason == Reason::UnsupportedLayout);
        }
    }

    void test_vector_validation()
    {
        for (unsigned v = 0; v < 256; ++v)
        {
            const bool expected = v >= 0x30 && v != 0x80 && v != 0xFF;
            CHECK(PCI::Msi::vector_is_valid(static_cast<uint8_t>(v)) == expected);
        }
        // Exceptions, PIC range, syscall and catch-all are all refused.
        for (unsigned v = 0; v < 48; ++v)
            CHECK(!PCI::Msi::vector_is_valid(static_cast<uint8_t>(v)));
        CHECK(!PCI::Msi::vector_is_valid(0x80));
        CHECK(PCI::Msi::vector_is_valid(0x50));
    }

    void test_message()
    {
        for (unsigned id = 0; id < 256; ++id)
        {
            const uint32_t a = PCI::Msi::message_address(static_cast<uint8_t>(id));
            CHECK((a & 0xFFF00000U) == 0xFEE00000U);
            CHECK(((a >> 12) & 0xFFU) == id);
            CHECK((a & 0xFFFU) == 0);       // physical mode, no redirection
        }
        CHECK(PCI::Msi::message_address(0) == 0xFEE00000U);
        for (unsigned v = 0; v < 256; ++v)
            CHECK(PCI::Msi::message_data(static_cast<uint8_t>(v)) == v);
        CHECK((PCI::Msi::message_data(0x50) & 0x0700U) == 0);  // fixed delivery
        CHECK((PCI::Msi::message_data(0x50) & 0x8000U) == 0);  // edge
    }

    void test_describe()
    {
        using PCI::Msi::Reason;
        for (uint8_t r = 0; r <= static_cast<uint8_t>(Reason::ReadbackMismatch); ++r)
        {
            const char* t = PCI::Msi::describe(static_cast<Reason>(r));
            CHECK(t != nullptr && t[0] != '\0');
        }
    }
}

int main()
{
    test_layouts();
    test_vectors_capable_one_to_thirtytwo();
    test_rejections();
    test_vector_validation();
    test_message();
    test_describe();
    std::printf("msi_setup_host_test: %llu checks, %llu failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
