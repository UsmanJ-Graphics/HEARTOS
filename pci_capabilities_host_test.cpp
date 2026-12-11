/*
 * Standalone host test for kernel/drivers/pci_capabilities.hpp.
 * Standard library only; no port I/O, no third-party packages.
 *
 *   g++ -std=c++17 -Wall -Wextra -Wpedantic -Werror -O2 \
 *       tests/pci_capabilities_host_test.cpp -o /tmp/pci_capabilities_host_test \
 *       && /tmp/pci_capabilities_host_test
 */

#include "../kernel/drivers/pci_capabilities.hpp"

#include <cstdio>
#include <cstring>

using namespace PCI::Capabilities;

static int failures = 0;
static int checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++checks;                                                            \
        if (!(cond)) {                                                       \
            ++failures;                                                      \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
        }                                                                    \
    } while (0)

/* Synthetic config space that also audits every reader call. */
struct Fixture
{
    uint8_t bytes[256];
    unsigned reads = 0;
    bool out_of_range = false; /* reader was asked for offset outside 0..255 */
    int fail_at = -1;          /* make reads of this offset fail */

    Fixture() { std::memset(bytes, 0, sizeof bytes); }

    /* Writes past offset 255 are dropped so truncated records can be built
     * without overrunning the fixture itself. */
    void set8(unsigned off, uint8_t v) { if (off < 256) bytes[off] = v; }
    void set16(unsigned off, uint16_t v) { set8(off, v & 0xFF); set8(off + 1, v >> 8); }
    void set32(unsigned off, uint32_t v) { set16(off, v & 0xFFFF); set16(off + 2, v >> 16); }

    /* Capabilities List bit + pointer. */
    void list(uint8_t first) { set16(0x06, 0x0010); bytes[0x34] = first; }
    void cap(unsigned off, uint8_t id, uint8_t next) { set8(off, id); set8(off + 1, next); }
    void msi(unsigned off, uint8_t next, uint16_t control)
    {
        cap(off, CAP_ID_MSI, next);
        set16(off + 2, control);
    }
    void msix(unsigned off, uint8_t next, uint16_t control, uint32_t table, uint32_t pba)
    {
        cap(off, CAP_ID_MSIX, next);
        set16(off + 2, control);
        set32(off + 4, table);
        set32(off + 8, pba);
    }
};

static bool reader(void* context, uint16_t offset, uint8_t* value)
{
    Fixture* f = static_cast<Fixture*>(context);
    ++f->reads;
    if (offset >= 256) { f->out_of_range = true; return false; }
    if (f->fail_at == offset) return false;
    *value = f->bytes[offset];
    return true;
}

static Result run(Fixture& f)
{
    Result r = parse(reader, &f);
    CHECK(!f.out_of_range);
    return r;
}

static void test_no_list()
{
    Fixture f;
    f.bytes[0x34] = 0x40; /* pointer present but Status bit clear: ignored */
    f.cap(0x40, 0x05, 0);
    Result r = run(f);
    CHECK(r.status == Status::NoCapabilities);
    CHECK(list_is_valid(r) && r.error == Error::None);
    CHECK(r.count == 0 && !r.has_msi && !r.has_msix);

    Fixture g;
    g.list(0); /* bit set, empty list */
    r = run(g);
    CHECK(r.status == Status::NoCapabilities && r.count == 0);
}

static void test_ordinary_capability()
{
    Fixture f;
    f.list(0x40);
    f.cap(0x40, 0x01, 0); /* power management */
    Result r = run(f);
    CHECK(r.status == Status::Ok && r.error == Error::None);
    CHECK(r.count == 1 && r.entries[0].id == 0x01 && r.entries[0].offset == 0x40);
    CHECK(!r.has_msi && !r.has_msix);

    Fixture g; /* highest legal record offset */
    g.list(0xFC);
    g.cap(0xFC, 0x01, 0);
    r = run(g);
    CHECK(r.status == Status::Ok && r.count == 1);
}

static void test_msi_variants()
{
    struct { uint16_t control; uint8_t len; uint8_t vectors; bool is64, mask, enabled; } cases[] = {
        {0x0000, 10, 1, false, false, false},
        {0x0001 | (3 << 1), 10, 8, false, false, true},
        {0x0080 | (5 << 1), 14, 32, true, false, false},
        {0x0100 | (1 << 1), 20, 2, false, true, false},
        {0x0180 | (2 << 1), 24, 4, true, true, false},
    };
    for (const auto& c : cases)
    {
        Fixture f;
        f.list(0x50);
        f.msi(0x50, 0, c.control);
        Result r = run(f);
        CHECK(r.status == Status::Ok && r.has_msi && !r.has_msix);
        CHECK(r.msi.offset == 0x50 && r.msi.length == c.len);
        CHECK(r.msi.vectors_supported == c.vectors);
        CHECK(r.msi.address_64bit == c.is64);
        CHECK(r.msi.per_vector_masking == c.mask);
        CHECK(r.msi.enabled == c.enabled);
    }
}

static void test_msi_invalid()
{
    Fixture f; /* multiple-message-capable 6 and 7 are reserved */
    f.list(0x50);
    f.msi(0x50, 0, 6 << 1);
    Result r = run(f);
    CHECK(r.status == Status::Malformed && r.error == Error::BadMsi && r.error_offset == 0x50);
    CHECK(!r.has_msi);
}

static void test_msix()
{
    Fixture f;
    f.list(0x70);
    f.msix(0x70, 0, 0x8000 | 0x4000 | 15, 0x00002000 | 3, 0x00003000 | 3);
    Result r = run(f);
    CHECK(r.status == Status::Ok && r.has_msix && !r.has_msi);
    CHECK(r.msix.offset == 0x70 && r.msix.table_size == 16);
    CHECK(r.msix.table_bir == 3 && r.msix.table_offset == 0x2000);
    CHECK(r.msix.pba_bir == 3 && r.msix.pba_offset == 0x3000);
    CHECK(r.msix.enabled && r.msix.function_masked);

    Fixture g; /* max size, different BARs, low offsets */
    g.list(0x70);
    g.msix(0x70, 0, 0x07FF, 0x0 | 0, 0x0 | 5);
    r = run(g);
    CHECK(r.status == Status::Ok && r.msix.table_size == 2048);
    CHECK(r.msix.table_bir == 0 && r.msix.pba_bir == 5);
    CHECK(!r.msix.enabled && !r.msix.function_masked);

    Fixture h; /* same BAR, PBA directly after the table */
    h.list(0x70);
    h.msix(0x70, 0, 3, 0x1000, 0x1040);
    r = run(h);
    CHECK(r.status == Status::Ok && r.msix.pba_offset == 0x1040);
}

static void test_msix_invalid()
{
    Fixture f; /* reserved BIR 6 */
    f.list(0x70);
    f.msix(0x70, 0, 3, 0x1000 | 6, 0x2000);
    Result r = run(f);
    CHECK(r.status == Status::Malformed && r.error == Error::BadMsix && !r.has_msix);

    Fixture g; /* reserved BIR 7 in the PBA */
    g.list(0x70);
    g.msix(0x70, 0, 3, 0x1000, 0x2000 | 7);
    CHECK(run(g).error == Error::BadMsix);

    Fixture h; /* BIR 2 is not a BAR on a type 1 (bridge) header */
    h.bytes[0x0E] = 0x01;
    h.list(0x70);
    h.msix(0x70, 0, 3, 0x1000 | 2, 0x2000);
    CHECK(run(h).error == Error::BadMsix);
    Fixture h2;
    h2.bytes[0x0E] = 0x01;
    h2.list(0x70);
    h2.msix(0x70, 0, 3, 0x1000 | 1, 0x2000);
    CHECK(run(h2).status == Status::Ok);

    Fixture o; /* table and PBA overlap in the same BAR */
    o.list(0x70);
    o.msix(0x70, 0, 7, 0x1000, 0x1010);
    CHECK(run(o).error == Error::BadMsix);
    Fixture o2; /* overlap is fine across different BARs */
    o2.list(0x70);
    o2.msix(0x70, 0, 7, 0x1000, 0x1010 | 1);
    CHECK(run(o2).status == Status::Ok);

    Fixture w; /* table runs past 4 GiB */
    w.list(0x70);
    w.msix(0x70, 0, 0x07FF, 0xFFFFFFF8u, 0x1000 | 1);
    CHECK(run(w).error == Error::BadMsix);
}

static void test_multiple_capabilities()
{
    Fixture f;
    f.list(0x40);
    f.cap(0x40, 0x01, 0x50);
    f.msi(0x50, 0x60, 0x0080 | (2 << 1));
    f.cap(0x60, 0x10, 0x70); /* PCI Express */
    f.msix(0x70, 0, 7, 0x4000, 0x5000);
    Result r = run(f);
    CHECK(r.status == Status::Ok && r.count == 4);
    CHECK(r.entries[0].offset == 0x40 && r.entries[1].id == CAP_ID_MSI);
    CHECK(r.entries[2].id == 0x10 && r.entries[3].id == CAP_ID_MSIX);
    CHECK(r.has_msi && r.has_msix);
    CHECK(r.msi.vectors_supported == 4 && r.msix.table_size == 8);

    Fixture d; /* two MSI capabilities is malformed */
    d.list(0x40);
    d.msi(0x40, 0x50, 0);
    d.msi(0x50, 0, 0);
    Result dr = run(d);
    CHECK(dr.status == Status::Malformed && dr.error == Error::DuplicateCapability);
    CHECK(dr.error_offset == 0x50 && !dr.has_msi);
}

static void test_bad_pointers()
{
    Fixture a; /* unaligned first pointer */
    a.list(0x41);
    Result r = run(a);
    CHECK(r.status == Status::Malformed && r.error == Error::BadPointerAlignment && r.error_offset == 0x41);

    Fixture b; /* inside the standard header */
    b.list(0x3C);
    r = run(b);
    CHECK(r.status == Status::Malformed && r.error == Error::PointerOutOfRange && r.error_offset == 0x3C);

    Fixture c; /* 0xFF: unaligned and past the last record */
    c.list(0xFF);
    CHECK(run(c).status == Status::Malformed);

    Fixture d; /* bad next pointer after a good record; diagnostics kept */
    d.list(0x40);
    d.msi(0x40, 0x52, 0);
    r = run(d);
    CHECK(r.status == Status::Malformed && r.error == Error::BadPointerAlignment);
    CHECK(r.count == 1 && !r.has_msi);

    Fixture e; /* next pointer into the header */
    e.list(0x40);
    e.cap(0x40, 0x01, 0x10);
    CHECK(run(e).error == Error::PointerOutOfRange);
}

static void test_truncated()
{
    Fixture a; /* MSI 32-bit needs 10 bytes */
    a.list(0xFC);
    a.msi(0xFC, 0, 0);
    Result r = run(a);
    CHECK(r.status == Status::Malformed && r.error == Error::TruncatedCapability && r.error_offset == 0xFC);

    Fixture b; /* MSI 64-bit + masking needs 24 bytes */
    b.list(0xF0);
    b.msi(0xF0, 0, 0x0180);
    CHECK(run(b).error == Error::TruncatedCapability);
    Fixture b2; /* the same record just fits at 0xE8 */
    b2.list(0xE8);
    b2.msi(0xE8, 0, 0x0180);
    CHECK(run(b2).status == Status::Ok);

    Fixture c; /* MSI-X needs 12 bytes */
    c.list(0xF8);
    c.msix(0xF8, 0, 0, 0x1000, 0x2000);
    r = run(c);
    CHECK(r.status == Status::Malformed && r.error == Error::TruncatedCapability && r.error_offset == 0xF8 && !r.has_msix);
    Fixture c2;
    c2.list(0xF4);
    c2.msix(0xF4, 0, 0, 0x1000, 0x2000);
    CHECK(run(c2).status == Status::Ok);
}

static void test_cycles()
{
    Fixture a; /* self cycle */
    a.list(0x40);
    a.cap(0x40, 0x01, 0x40);
    Result r = run(a);
    CHECK(r.status == Status::Malformed && r.error == Error::Cycle && r.error_offset == 0x40 && r.count == 1);

    Fixture b; /* 3-node cycle that does not include the first node */
    b.list(0x40);
    b.cap(0x40, 0x01, 0x50);
    b.cap(0x50, 0x01, 0x60);
    b.cap(0x60, 0x01, 0x70);
    b.cap(0x70, 0x01, 0x50);
    r = run(b);
    CHECK(r.status == Status::Malformed && r.error == Error::Cycle && r.error_offset == 0x50 && r.count == 4);
    CHECK(!r.has_msi && !r.has_msix);
}

/* Chain of n distinct dword-aligned records starting at 0x40. */
static Fixture chain(unsigned n)
{
    Fixture f;
    f.list(0x40);
    for (unsigned i = 0; i < n; ++i)
    {
        const unsigned off = 0x40 + 4 * i;
        f.cap(off, 0x01, i + 1 < n ? off + 4 : 0);
    }
    return f;
}

static void test_link_limit()
{
    Fixture at_limit = chain(MAX_LINKS);
    Result r = run(at_limit);
    CHECK(r.status == Status::Ok && r.count == MAX_LINKS);

    Fixture over = chain(MAX_LINKS + 1);
    r = run(over);
    CHECK(r.status == Status::Malformed && r.error == Error::LinkLimit);
    CHECK(r.count == MAX_LINKS && r.error_offset == 0x40 + 4 * MAX_LINKS);

    Fixture full = chain(48); /* every legal slot 0x40..0xFC */
    r = run(full);
    CHECK(r.status == Status::Malformed && r.error == Error::LinkLimit);
    CHECK(full.reads < 4 * 1000);
}

static void test_unreadable_and_unsupported()
{
    Fixture a;
    a.list(0x40);
    a.fail_at = 0x06;
    CHECK(run(a).status == Status::Unreadable);

    Fixture b; /* read fails inside an MSI record */
    b.list(0x40);
    b.msi(0x40, 0, 0);
    b.fail_at = 0x42;
    Result r = run(b);
    CHECK(r.status == Status::Unreadable && r.error == Error::ReadFailed && r.error_offset == 0x42);

    Result n = parse(nullptr, nullptr);
    CHECK(n.status == Status::Unreadable && n.error == Error::ReadFailed);

    Fixture c; /* CardBus header: not handled */
    c.bytes[0x0E] = 0x02;
    c.list(0x40);
    r = run(c);
    CHECK(r.status == Status::Unsupported && r.error == Error::UnsupportedHeaderType && !list_is_valid(r));

    Fixture d; /* multi-function bit is masked off the header type */
    d.bytes[0x0E] = 0x80;
    d.list(0x40);
    d.cap(0x40, 0x01, 0);
    r = run(d);
    CHECK(r.status == Status::Ok && r.header_type == 0);
}

/* Deterministic random configs: must terminate, never read outside 0..255,
 * and only report coherent results. */
static void test_random_fuzz()
{
    uint32_t state = 0x12345678u;
    auto next = [&state]() {
        state ^= state << 13; state ^= state >> 17; state ^= state << 5;
        return state;
    };
    for (int iter = 0; iter < 200000; ++iter)
    {
        Fixture f;
        for (int i = 0; i < 256; ++i)
            f.bytes[i] = static_cast<uint8_t>(next());
        if (iter & 1) { f.set16(0x06, 0x0010 | (next() & 0xFFFF)); }
        if (iter & 2) { f.bytes[0x0E] &= 0x81; }
        if (iter & 4) { for (int i = 0x40; i < 256; ++i) if (next() & 1) f.bytes[i] &= 0xFC; }
        Result r = parse(reader, &f);
        CHECK(!f.out_of_range);
        CHECK(r.count <= MAX_LINKS);
        CHECK(f.reads <= 4u + 3u * 32u + 32u * 16u);
        if (!list_is_valid(r)) CHECK(!r.has_msi && !r.has_msix);
        if (r.status == Status::NoCapabilities) CHECK(r.count == 0);
        for (unsigned i = 0; i < r.count; ++i)
        {
            CHECK(r.entries[i].offset >= LIST_START && (r.entries[i].offset & 3) == 0);
            for (unsigned j = 0; j < i; ++j)
                CHECK(r.entries[i].offset != r.entries[j].offset);
        }
        if (r.status == Status::Ok && r.has_msi)
            CHECK(r.msi.offset + r.msi.length <= 256);
        if (r.status == Status::Ok && r.has_msix)
            CHECK(r.msix.offset + 12 <= 256 && r.msix.table_bir < 6);
    }
}

int main()
{
    test_no_list();
    test_ordinary_capability();
    test_msi_variants();
    test_msi_invalid();
    test_msix();
    test_msix_invalid();
    test_multiple_capabilities();
    test_bad_pointers();
    test_truncated();
    test_cycles();
    test_link_limit();
    test_unreadable_and_unsupported();
    test_random_fuzz();

    std::printf("%d checks, %d failures\n", checks, failures);
    std::printf(failures ? "pci_capabilities_host_test: FAIL\n"
                         : "pci_capabilities_host_test: PASS\n");
    return failures ? 1 : 0;
}
