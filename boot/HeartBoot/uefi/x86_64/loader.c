#include <efi.h>
#include <efilib.h>
#include <stdint.h>
#include <stddef.h>
#include "heartos_boot.h"

#define HEARTOS_KERNEL_PATH L"\\EFI\\HEARTOS\\kernel.elf"
#define HEARTOS_KERNEL_LOAD_ADDRESS 0x100000ULL
#define HEARTOS_STACK_SIZE 0x20000ULL
#define HEARTOS_STACK_MAX_ADDRESS 0x7FFFFFFFULL
#define PAGE_SIZE 0x1000ULL
#define LARGE_PAGE_SIZE 0x200000ULL
#define IDENTITY_MAP_LIMIT 0x100000000ULL
#define IDENTITY_PAGE_TABLE_PAGES 8
#define HEARTOS_MAX_KERNEL_SPAN 0x40000000ULL

#if !defined(__GNUC__) || !defined(__x86_64__)
#error "The x86_64 UEFI loader requires GCC's ms_abi attribute"
#endif

#define HEARTOS_MS_ABI __attribute__((ms_abi))

static const char bootloader_name[] = "HeartBoot UEFI x86_64";
static const char bootloader_version[] = "0.2";

struct Elf64_Ehdr
{
    unsigned char e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64_Phdr
{
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

#define PT_LOAD 1
#define EM_X86_64 62
#define PF_X 1

static HeartOSBootInfo boot_info;

/*
 * Local memory/GUID helpers.
 *
 * gnu-efi 4.0 builds its library with -DGNU_EFI_USE_MS_ABI, so SetMem(),
 * CopyMem() and CompareGuid() are compiled with the Microsoft x64 calling
 * convention (rcx/rdx/r8). This project does not define GNU_EFI_USE_MS_ABI, so
 * its calls used the SysV convention (rdi/rsi/rdx): the library then read
 * garbage arguments, silently copying nothing and clearing nothing. Doing
 * these operations locally keeps the loader independent of that ABI choice
 * and of the gnu-efi version.
 */
static void hb_memset(void* dest, uint8_t value, UINTN size)
{
    volatile uint8_t* d = (volatile uint8_t*)dest;
    for (UINTN i = 0; i < size; ++i)
        d[i] = value;
}

static void hb_memcpy(void* dest, const void* src, UINTN size)
{
    volatile uint8_t* d = (volatile uint8_t*)dest;
    const uint8_t* s = (const uint8_t*)src;
    for (UINTN i = 0; i < size; ++i)
        d[i] = s[i];
}

static int hb_memeq(const void* a, const void* b, UINTN size)
{
    const uint8_t* x = (const uint8_t*)a;
    const uint8_t* y = (const uint8_t*)b;
    for (UINTN i = 0; i < size; ++i)
        if (x[i] != y[i])
            return 0;
    return 1;
}

static int guid_equal(const EFI_GUID* a, const EFI_GUID* b)
{
    return hb_memeq(a, b, sizeof(EFI_GUID));
}

typedef EFI_STATUS (HEARTOS_MS_ABI *efi_get_memory_map_ms_abi_t)(
    UINTN*,
    EFI_MEMORY_DESCRIPTOR*,
    UINTN*,
    UINTN*,
    UINT32*);

typedef EFI_STATUS (HEARTOS_MS_ABI *efi_exit_boot_services_ms_abi_t)(
    EFI_HANDLE,
    UINTN);

/*
 * Call these two final services using the x86_64 UEFI ABI directly.  This
 * avoids relying on GNU-EFI's variadic trampoline for the five-argument
 * GetMemoryMap call and makes the critical handoff convention explicit.
 */
static EFI_STATUS call_get_memory_map(
    EFI_BOOT_SERVICES* bs,
    UINTN* size,
    EFI_MEMORY_DESCRIPTOR* map,
    UINTN* key,
    UINTN* descriptor_size,
    UINT32* descriptor_version)
{
    efi_get_memory_map_ms_abi_t function =
        (efi_get_memory_map_ms_abi_t)(UINTN)bs->GetMemoryMap;
    return function(size, map, key, descriptor_size, descriptor_version);
}

static EFI_STATUS call_exit_boot_services(
    EFI_BOOT_SERVICES* bs,
    EFI_HANDLE image,
    UINTN key)
{
    efi_exit_boot_services_ms_abi_t function =
        (efi_exit_boot_services_ms_abi_t)(UINTN)bs->ExitBootServices;
    return function(image, key);
}

static EFI_STATUS create_identity_page_tables(
    EFI_SYSTEM_TABLE* st,
    EFI_PHYSICAL_ADDRESS* pml4_address)
{
    const UINTN pages = IDENTITY_PAGE_TABLE_PAGES;
    EFI_PHYSICAL_ADDRESS address = IDENTITY_MAP_LIMIT - 1;
    EFI_STATUS status = uefi_call_wrapper(
        st->BootServices->AllocatePages,
        4,
        AllocateMaxAddress,
        EfiLoaderData,
        pages,
        &address);

    if (EFI_ERROR(status))
        return status;

    uint64_t* pml4 = (uint64_t*)(UINTN)address;
    uint64_t* pdpt = pml4 + 512;
    hb_memset(pml4, 0, pages * PAGE_SIZE);

    /* One PML4 slot with four 1 GiB regions covers physical addresses 0-4 GiB. */
    pml4[0] = (address + PAGE_SIZE) | 0x3;

    /*
     * Also provide the conventional higher-half direct map used by x86_64
     * kernels: FFFFFFFF80000000 -> physical 0. Its canonical high-half range
     * covers the first 2 GiB, which includes the faulting VA from the report.
     */
    pml4[511] = (address + PAGE_SIZE) | 0x3;

    for (UINTN gigabyte = 0; gigabyte < 4; ++gigabyte)
    {
        const EFI_PHYSICAL_ADDRESS pd_address =
            address + (2 + gigabyte) * PAGE_SIZE;
        uint64_t* pd = (uint64_t*)(UINTN)pd_address;
        pdpt[gigabyte] = pd_address | 0x3;

        for (UINTN entry = 0; entry < 512; ++entry)
        {
            const UINT64 physical =
                (gigabyte * 512 + entry) * LARGE_PAGE_SIZE;
            pd[entry] = physical | 0x83; /* present, writable, 2 MiB page */
        }
    }

    for (UINTN gigabyte = 0; gigabyte < 2; ++gigabyte)
    {
        const UINTN pd_page = 6 + gigabyte;
        const EFI_PHYSICAL_ADDRESS pd_address = address + pd_page * PAGE_SIZE;
        uint64_t* pd = (uint64_t*)(UINTN)pd_address;
        pdpt[510 + gigabyte] = pd_address | 0x3;

        for (UINTN entry = 0; entry < 512; ++entry)
        {
            const UINT64 physical =
                (gigabyte * 512 + entry) * LARGE_PAGE_SIZE;
            pd[entry] = physical | 0x83;
        }
    }

    *pml4_address = address;
    return EFI_SUCCESS;
}

/*
 * Implemented in handoff.asm (NASM, SysV ABI: rdi = PML4, rsi = entry,
 * rdx = boot info). The old static "naked" C version that used to live here
 * shadowed the assembly one, so handoff.asm was linked but never called.
 */
extern __attribute__((sysv_abi, noreturn)) void handoff_to_kernel(
    EFI_PHYSICAL_ADDRESS pml4_address,
    UINT64 kernel_entry,
    HeartOSBootInfo* boot);

static EFI_STATUS read_file(
    EFI_HANDLE image,
    EFI_SYSTEM_TABLE* st,
    const CHAR16* path,
    void** buffer,
    UINTN* size)
{
    EFI_LOADED_IMAGE* loaded = NULL;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL* fs = NULL;
    EFI_FILE_PROTOCOL* root = NULL;
    EFI_FILE_PROTOCOL* file = NULL;
    EFI_FILE_INFO* info = NULL;
    EFI_STATUS status;
    EFI_GUID loaded_guid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    EFI_GUID fs_guid = EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID;
    UINTN info_size = 0;

    *buffer = NULL;
    *size = 0;

    status = uefi_call_wrapper(
        st->BootServices->HandleProtocol,
        3,
        image,
        &loaded_guid,
        (void**)&loaded);
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: loaded-image protocol lookup failed: %r\r\n", status);
        return status;
    }

    status = uefi_call_wrapper(
        st->BootServices->HandleProtocol,
        3,
        loaded->DeviceHandle,
        &fs_guid,
        (void**)&fs);
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: boot-volume filesystem lookup failed: %r\r\n", status);
        return status;
    }

    status = uefi_call_wrapper(fs->OpenVolume, 2, fs, &root);
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: opening boot volume failed: %r\r\n", status);
        return status;
    }

    status = uefi_call_wrapper(
        root->Open,
        5,
        root,
        &file,
        (CHAR16*)path,
        EFI_FILE_MODE_READ,
        0);
    /* Some firmware file implementations reject a leading root separator. */
    if (EFI_ERROR(status) && path[0] == L'\\')
    {
        file = NULL;
        status = uefi_call_wrapper(
            root->Open,
            5,
            root,
            &file,
            (CHAR16*)(path + 1),
            EFI_FILE_MODE_READ,
            0);
    }
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: opening kernel path on boot volume failed: %r\r\n",
              status);
        goto done;
    }

    status = uefi_call_wrapper(
        file->GetInfo,
        4,
        file,
        &gEfiFileInfoGuid,
        &info_size,
        NULL);
    if (status != EFI_BUFFER_TOO_SMALL)
    {
        Print(L"HeartBoot: querying kernel file size failed: %r\r\n", status);
        goto done;
    }

    status = uefi_call_wrapper(
        st->BootServices->AllocatePool,
        3,
        EfiLoaderData,
        info_size,
        (void**)&info);
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: allocating kernel file metadata failed: %r\r\n",
              status);
        goto done;
    }

    status = uefi_call_wrapper(
        file->GetInfo,
        4,
        file,
        &gEfiFileInfoGuid,
        &info_size,
        info);
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: reading kernel file metadata failed: %r\r\n",
              status);
        goto done;
    }

    if (info->FileSize == 0 || info->FileSize > 64 * 1024 * 1024ULL)
    {
        status = EFI_LOAD_ERROR;
        goto done;
    }

    *size = (UINTN)info->FileSize;

    status = uefi_call_wrapper(
        st->BootServices->AllocatePool,
        3,
        EfiLoaderData,
        *size,
        buffer);
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: allocating kernel file buffer failed: %r\r\n",
              status);
        goto done;
    }

    const UINTN expected_size = *size;
    status = uefi_call_wrapper(file->Read, 3, file, size, *buffer);
    if (!EFI_ERROR(status) && *size != expected_size)
    {
        Print(L"HeartBoot: short kernel read (%lu of %lu bytes)\r\n",
              (UINT64)*size, (UINT64)expected_size);
        status = EFI_LOAD_ERROR;
    }

    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: reading kernel image failed: %r\r\n", status);
        uefi_call_wrapper(st->BootServices->FreePool, 1, *buffer);
        *buffer = NULL;
        *size = 0;
    }

done:
    if (info)
        uefi_call_wrapper(st->BootServices->FreePool, 1, info);
    if (file)
        uefi_call_wrapper(file->Close, 1, file);
    if (root)
        uefi_call_wrapper(root->Close, 1, root);

    return status;
}

static EFI_STATUS load_kernel(
    EFI_HANDLE image,
    EFI_SYSTEM_TABLE* st,
    UINT64* entry,
    UINT64* base,
    UINT64* size)
{
    void* file_buffer = NULL;
    UINTN file_size = 0;
    EFI_STATUS status;

    status = read_file(
        image,
        st,
        HEARTOS_KERNEL_PATH,
        &file_buffer,
        &file_size);
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: kernel file read failed before ELF validation: %r\r\n",
              status);
        return status;
    }

    Print(L"HeartBoot: kernel file read (%lu bytes)\r\n", (UINT64)file_size);

    if (file_size < sizeof(struct Elf64_Ehdr))
    {
        Print(L"HeartBoot: kernel file is smaller than an ELF64 header\r\n");
        status = EFI_LOAD_ERROR;
        goto out;
    }

    struct Elf64_Ehdr* eh = (struct Elf64_Ehdr*)file_buffer;

    if (eh->e_ident[0] != 0x7F ||
        eh->e_ident[1] != 'E' ||
        eh->e_ident[2] != 'L' ||
        eh->e_ident[3] != 'F' ||
        eh->e_ident[4] != 2 ||
        eh->e_ident[5] != 1 ||
        eh->e_type != 2 ||
        eh->e_machine != EM_X86_64 ||
        eh->e_version != 1 ||
        eh->e_ehsize != sizeof(*eh) ||
        eh->e_phnum == 0 ||
        eh->e_phentsize != sizeof(struct Elf64_Phdr))
    {
        Print(L"HeartBoot: kernel ELF64 header is invalid or unsupported\r\n");
        status = EFI_LOAD_ERROR;
        goto out;
    }

    if (eh->e_phoff > file_size ||
        (uint64_t)eh->e_phnum * eh->e_phentsize > file_size - eh->e_phoff)
    {
        Print(L"HeartBoot: kernel ELF program-header table is out of bounds\r\n");
        status = EFI_LOAD_ERROR;
        goto out;
    }

    UINT64 min_paddr = UINT64_MAX;
    UINT64 max_paddr = 0;
    int entry_in_executable_segment = 0;

    for (uint16_t i = 0; i < eh->e_phnum; ++i)
    {
        struct Elf64_Phdr* ph = (struct Elf64_Phdr*)
            ((uint8_t*)file_buffer + eh->e_phoff +
             (uint64_t)i * eh->e_phentsize);

        if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
            continue;

        if (ph->p_filesz > ph->p_memsz ||
            ph->p_offset > file_size ||
            ph->p_filesz > file_size - ph->p_offset ||
            ph->p_paddr > UINT64_MAX - ph->p_memsz)
        {
            Print(L"HeartBoot: kernel ELF has an invalid PT_LOAD segment\r\n");
            status = EFI_LOAD_ERROR;
            goto out;
        }

        if (ph->p_paddr < min_paddr)
            min_paddr = ph->p_paddr;

        if (ph->p_paddr + ph->p_memsz > max_paddr)
            max_paddr = ph->p_paddr + ph->p_memsz;

        if ((ph->p_flags & PF_X) &&
            eh->e_entry >= ph->p_paddr &&
            eh->e_entry < ph->p_paddr + ph->p_memsz)
        {
            entry_in_executable_segment = 1;
        }
    }

    if (min_paddr == UINT64_MAX ||
        max_paddr <= min_paddr ||
        !entry_in_executable_segment ||
        min_paddr != HEARTOS_KERNEL_LOAD_ADDRESS)
    {
        Print(L"HeartBoot: kernel ELF has no supported load image at 0x%lx\r\n",
              (UINT64)HEARTOS_KERNEL_LOAD_ADDRESS);
        status = EFI_LOAD_ERROR;
        goto out;
    }

    UINT64 span = max_paddr - min_paddr;
    if (span > HEARTOS_MAX_KERNEL_SPAN)
    {
        Print(L"HeartBoot: kernel image span exceeds the loader limit\r\n");
        status = EFI_LOAD_ERROR;
        goto out;
    }

    UINTN pages = (UINTN)((span + PAGE_SIZE - 1) / PAGE_SIZE);
    EFI_PHYSICAL_ADDRESS load_address = HEARTOS_KERNEL_LOAD_ADDRESS;

    status = uefi_call_wrapper(
        st->BootServices->AllocatePages,
        4,
        AllocateAddress,
        EfiLoaderData,
        pages,
        &load_address);
    if (EFI_ERROR(status))
    {
        Print(L"HeartBoot: reserving kernel pages at 0x%lx (%lu pages) failed: %r\r\n",
              (UINT64)load_address, (UINT64)pages, status);
        goto out;
    }

    hb_memset((void*)(UINTN)load_address, 0, pages * PAGE_SIZE);

    for (uint16_t i = 0; i < eh->e_phnum; ++i)
    {
        struct Elf64_Phdr* ph = (struct Elf64_Phdr*)
            ((uint8_t*)file_buffer + eh->e_phoff +
             (uint64_t)i * eh->e_phentsize);

        if (ph->p_type != PT_LOAD || ph->p_memsz == 0 || ph->p_filesz == 0)
            continue;

        uint8_t* dest = (uint8_t*)(UINTN)(load_address + ph->p_paddr - min_paddr);
        const uint8_t* srcp = (const uint8_t*)file_buffer + ph->p_offset;
        const UINTN len = (UINTN)ph->p_filesz;

        hb_memcpy(dest, srcp, len);

        if (!hb_memeq(dest, srcp, len))
        {
            Print(L"ERROR: kernel segment copy verification failed\r\n");
            status = EFI_LOAD_ERROR;
            goto out;
        }
    }

    *entry = (UINT64)load_address + (eh->e_entry - min_paddr);
    *base = (UINT64)load_address;
    *size = span;
    status = EFI_SUCCESS;

out:
    if (file_buffer)
        uefi_call_wrapper(st->BootServices->FreePool, 1, file_buffer);

    return status;
}

static EFI_STATUS find_gop(
    EFI_SYSTEM_TABLE* st,
    EFI_GRAPHICS_OUTPUT_PROTOCOL** gop)
{
    EFI_GUID guid = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID;

    return uefi_call_wrapper(
        st->BootServices->LocateProtocol,
        3,
        &guid,
        NULL,
        (void**)gop);
}

static void find_acpi(
    EFI_SYSTEM_TABLE* st,
    UINT64* rsdp,
    UINT64* revision)
{
    EFI_GUID acpi20 = ACPI_20_TABLE_GUID;
    EFI_GUID acpi10 = ACPI_TABLE_GUID;

    *rsdp = 0;
    *revision = 0;

    for (UINTN i = 0; i < st->NumberOfTableEntries; ++i)
    {
        EFI_CONFIGURATION_TABLE* table = &st->ConfigurationTable[i];

        if (guid_equal(&table->VendorGuid, &acpi20))
        {
            *rsdp = (UINT64)(UINTN)table->VendorTable;
            *revision = 2;
            return;
        }
    }

    for (UINTN i = 0; i < st->NumberOfTableEntries; ++i)
    {
        EFI_CONFIGURATION_TABLE* table = &st->ConfigurationTable[i];

        if (guid_equal(&table->VendorGuid, &acpi10))
        {
            *rsdp = (UINT64)(UINTN)table->VendorTable;
            *revision = 1;
            return;
        }
    }
}

static EFI_STATUS allocate_kernel_stack(
    EFI_SYSTEM_TABLE* st,
    UINT64* base,
    UINT64* size)
{
    const UINTN pages = (UINTN)((HEARTOS_STACK_SIZE + PAGE_SIZE - 1) / PAGE_SIZE);
    EFI_PHYSICAL_ADDRESS address = HEARTOS_STACK_MAX_ADDRESS;

    EFI_STATUS status = uefi_call_wrapper(
        st->BootServices->AllocatePages,
        4,
        AllocateMaxAddress,
        EfiLoaderData,
        pages,
        &address);

    if (EFI_ERROR(status))
        return status;

    *base = (UINT64)address;
    *size = pages * PAGE_SIZE;
    return EFI_SUCCESS;
}

static EFI_STATUS get_memory_map_and_exit(
    EFI_HANDLE image,
    EFI_SYSTEM_TABLE* st,
    EFI_MEMORY_DESCRIPTOR** map,
    UINTN* map_size,
    UINTN* descriptor_size,
    UINT32* descriptor_version)
{
    EFI_STATUS status;
    UINTN capacity = 64 * 1024;
    EFI_MEMORY_DESCRIPTOR* memory_map = NULL;
    UINTN memory_map_pages = 0;

    for (int growth = 0; growth < 4; ++growth)
    {
        memory_map_pages = (capacity + PAGE_SIZE - 1) / PAGE_SIZE;
        EFI_PHYSICAL_ADDRESS memory_map_address = IDENTITY_MAP_LIMIT - 1;
        status = uefi_call_wrapper(
            st->BootServices->AllocatePages,
            4,
            AllocateMaxAddress,
            EfiLoaderData,
            memory_map_pages,
            &memory_map_address);
        if (EFI_ERROR(status))
            return status;

        memory_map = (EFI_MEMORY_DESCRIPTOR*)(UINTN)memory_map_address;
        const UINTN allocated_bytes = memory_map_pages * PAGE_SIZE;

        for (int attempt = 0; attempt < 8; ++attempt)
        {
            UINTN size = allocated_bytes;
            UINTN key = 0;
            UINTN descriptor_bytes = 0;
            UINT32 descriptor_ver = 0;

            status = call_get_memory_map(
                st->BootServices,
                &size,
                memory_map,
                &key,
                &descriptor_bytes,
                &descriptor_ver);

            if (status == EFI_BUFFER_TOO_SMALL)
            {
                uefi_call_wrapper(
                    st->BootServices->FreePages,
                    2,
                    memory_map_address,
                    memory_map_pages);
                memory_map = NULL;
                if (descriptor_bytes > (UINT64_MAX - size) / 16)
                    return EFI_OUT_OF_RESOURCES;
                capacity = size + descriptor_bytes * 16;
                if (capacity <= allocated_bytes)
                    capacity = allocated_bytes + 64 * 1024;
                break;
            }

            if (EFI_ERROR(status))
            {
                uefi_call_wrapper(
                    st->BootServices->FreePages,
                    2,
                    memory_map_address,
                    memory_map_pages);
                return status;
            }

            /* IMPORTANT: no Print(), allocation, or other Boot Service here. */
            status = call_exit_boot_services(
                st->BootServices,
                image,
                key);

            if (!EFI_ERROR(status))
            {
                *map = memory_map;
                *map_size = size;
                *descriptor_size = descriptor_bytes;
                *descriptor_version = descriptor_ver;
                return EFI_SUCCESS;
            }

            if (status != EFI_INVALID_PARAMETER)
            {
                uefi_call_wrapper(
                    st->BootServices->FreePages,
                    2,
                    memory_map_address,
                    memory_map_pages);
                return status;
            }

            /* ExitBootServices invalidated the key; immediately reacquire it. */
        }

        if (memory_map)
        {
            uefi_call_wrapper(
                st->BootServices->FreePages,
                2,
                memory_map_address,
                memory_map_pages);
            memory_map = NULL;
        }
    }

    return EFI_ABORTED;
}

static void halt_forever(void)
{
    for (;;)
        __asm__ __volatile__("hlt");
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE* st)
{
    InitializeLib(image, st);

    Print(L"\r\nHeartBoot UEFI x86_64\r\n");
    Print(L"Loading HeartKernel...\r\n");

    EFI_LOADED_IMAGE* this_image = NULL;
    EFI_GUID loaded_guid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
    EFI_STATUS status = uefi_call_wrapper(
        st->BootServices->HandleProtocol,
        3,
        image,
        &loaded_guid,
        (void**)&this_image);
    if (EFI_ERROR(status) || !this_image || !this_image->ImageBase)
    {
        Print(L"ERROR: cannot inspect the UEFI loader image: %r\r\n", status);
        halt_forever();
    }

    const UINT64 loader_base = (UINT64)(UINTN)this_image->ImageBase;
    if (loader_base >= IDENTITY_MAP_LIMIT ||
        (UINT64)this_image->ImageSize > IDENTITY_MAP_LIMIT - loader_base)
    {
        Print(L"ERROR: UEFI loader image is outside the initial 4 GiB identity map\r\n");
        halt_forever();
    }

    UINT64 kernel_entry = 0;
    UINT64 kernel_base = 0;
    UINT64 kernel_size = 0;

    status = load_kernel(
        image,
        st,
        &kernel_entry,
        &kernel_base,
        &kernel_size);

    if (EFI_ERROR(status))
    {
        Print(L"ERROR: kernel load failed: %r\r\n", status);
        halt_forever();
    }

    Print(L"Kernel loaded at 0x%lx\r\n", kernel_base);

    EFI_GRAPHICS_OUTPUT_PROTOCOL* gop = NULL;
    status = find_gop(st, &gop);
    if (EFI_ERROR(status) || !gop || !gop->Mode)
    {
        Print(L"ERROR: GOP unavailable: %r\r\n", status);
        halt_forever();
    }

    UINT64 rsdp = 0;
    UINT64 acpi_revision = 0;
    find_acpi(st, &rsdp, &acpi_revision);

    UINT64 stack_base = 0;
    UINT64 stack_size = 0;
    status = allocate_kernel_stack(st, &stack_base, &stack_size);
    if (EFI_ERROR(status))
    {
        Print(L"ERROR: kernel stack allocation failed: %r\r\n", status);
        halt_forever();
    }

    boot_info.magic = HEARTOS_BOOT_MAGIC;
    boot_info.version = HEARTOS_BOOT_VERSION;
    boot_info.size = sizeof(HeartOSBootInfo);
    boot_info.boot_protocol = HEARTOS_BOOT_PROTOCOL_UEFI;
    boot_info.reserved = 0;

    boot_info.framebuffer.base = (UINT64)gop->Mode->FrameBufferBase;
    boot_info.framebuffer.size = (UINT64)gop->Mode->FrameBufferSize;
    boot_info.framebuffer.width = gop->Mode->Info->HorizontalResolution;
    boot_info.framebuffer.height = gop->Mode->Info->VerticalResolution;
    boot_info.framebuffer.pixels_per_scanline = gop->Mode->Info->PixelsPerScanLine;

    if (gop->Mode->Info->PixelFormat == PixelBlueGreenRedReserved8BitPerColor)
        boot_info.framebuffer.format = HEARTOS_PIXEL_BGR_RESERVED8;
    else if (gop->Mode->Info->PixelFormat == PixelBitMask)
        boot_info.framebuffer.format = HEARTOS_PIXEL_BIT_MASK;
    else if (gop->Mode->Info->PixelFormat == PixelRedGreenBlueReserved8BitPerColor)
        boot_info.framebuffer.format = HEARTOS_PIXEL_RGB_RESERVED8;
    else
        boot_info.framebuffer.format = HEARTOS_PIXEL_BLT_ONLY;

    boot_info.memory_map = 0;
    boot_info.memory_map_size = 0;
    boot_info.memory_map_descriptor_size = 0;
    boot_info.memory_map_descriptor_version = 0;
    boot_info.reserved2 = 0;

    boot_info.rsdp = rsdp;
    boot_info.acpi_revision = acpi_revision;
    boot_info.kernel_base = kernel_base;
    boot_info.kernel_size = kernel_size;
    boot_info.kernel_entry = kernel_entry;
    boot_info.bootloader_name = (UINT64)(UINTN)bootloader_name;
    boot_info.bootloader_version = (UINT64)(UINTN)bootloader_version;
    boot_info.command_line = 0;
    boot_info.system_table = (UINT64)(UINTN)st;
    boot_info.stack_base = stack_base;
    boot_info.stack_size = stack_size;
    boot_info.pixel_mask.red = gop->Mode->Info->PixelInformation.RedMask;
    boot_info.pixel_mask.green = gop->Mode->Info->PixelInformation.GreenMask;
    boot_info.pixel_mask.blue = gop->Mode->Info->PixelInformation.BlueMask;
    boot_info.pixel_mask.reserved = gop->Mode->Info->PixelInformation.ReservedMask;

    Print(L"GOP %ux%u pitch=%u framebuffer=0x%lx\r\n",
          boot_info.framebuffer.width,
          boot_info.framebuffer.height,
          boot_info.framebuffer.pixels_per_scanline,
          boot_info.framebuffer.base);
    Print(L"ACPI RSDP=0x%lx\r\n", rsdp);
    if (boot_info.framebuffer.base >= IDENTITY_MAP_LIMIT ||
        boot_info.framebuffer.size > IDENTITY_MAP_LIMIT - boot_info.framebuffer.base)
    {
        Print(L"ERROR: GOP framebuffer is outside the initial 4 GiB identity map\r\n");
        halt_forever();
    }

    EFI_PHYSICAL_ADDRESS kernel_pml4 = 0;
    status = create_identity_page_tables(st, &kernel_pml4);
    if (EFI_ERROR(status))
    {
        Print(L"ERROR: kernel page table allocation failed: %r\r\n", status);
        halt_forever();
    }

    Print(L"Kernel identity page tables prepared\r\n");
    Print(L"Kernel entry=0x%lx span=0x%lx stack=0x%lx+0x%lx CR3=0x%lx\r\n",
          kernel_entry,
          kernel_size,
          stack_base,
          stack_size,
          kernel_pml4);
    const UINT64 entry_probe = *(volatile UINT64*)(UINTN)kernel_entry;
    if (entry_probe == 0)
    {
        Print(L"ERROR: first 8 bytes at kernel entry are zero; refusing to jump\r\n");
        halt_forever();
    }

    Print(L"Exiting UEFI Boot Services...\r\n");

    EFI_MEMORY_DESCRIPTOR* memory_map = NULL;
    UINTN memory_map_size = 0;
    UINTN descriptor_size = 0;
    UINT32 descriptor_version = 0;

    status = get_memory_map_and_exit(
        image,
        st,
        &memory_map,
        &memory_map_size,
        &descriptor_size,
        &descriptor_version);

    if (EFI_ERROR(status))
    {
        /* Boot Services are normally still available if ExitBootServices failed. */
        Print(L"ERROR: ExitBootServices failed: %r\r\n", status);
        halt_forever();
    }

    boot_info.memory_map = (UINT64)(UINTN)memory_map;
    boot_info.memory_map_size = memory_map_size;
    boot_info.memory_map_descriptor_size = descriptor_size;
    boot_info.memory_map_descriptor_version = descriptor_version;

    /*
     * The kernel uses identity-mapped physical pointers, including the GOP
     * framebuffer. Do not depend on OVMF's private page tables after handoff:
     * switch to our page tables, which identity-map the first 4 GiB.
     */
    handoff_to_kernel(
        kernel_pml4,
        kernel_entry,
        &boot_info);
}
