#ifndef HEARTOS_BOOT_H
#define HEARTOS_BOOT_H
#include <stdint.h>
#define HEARTOS_BOOT_MAGIC 0x4845415254424F54ULL
#define HEARTOS_BOOT_VERSION 2
#define HEARTOS_BOOT_PROTOCOL_BIOS 1
#define HEARTOS_BOOT_PROTOCOL_UEFI 2
#define HEARTOS_PIXEL_RGB_RESERVED8 0
#define HEARTOS_PIXEL_BGR_RESERVED8 1
#define HEARTOS_PIXEL_BIT_MASK 2
#define HEARTOS_PIXEL_BLT_ONLY 3
typedef struct HeartOSFramebuffer { uint64_t base,size; uint32_t width,height,pixels_per_scanline,format; } HeartOSFramebuffer;
typedef struct HeartOSMemoryMap { uint32_t type,reserved; uint64_t physical_start,virtual_start,number_of_pages,attributes; } HeartOSMemoryMap;
typedef struct HeartOSPixelMask { uint32_t red,green,blue,reserved; } HeartOSPixelMask;
typedef struct HeartOSBootInfo {
 uint64_t magic; uint32_t version,size,boot_protocol,reserved;
 struct HeartOSFramebuffer framebuffer;
 uint64_t memory_map,memory_map_size,memory_map_descriptor_size; uint32_t memory_map_descriptor_version,reserved2;
 uint64_t rsdp,acpi_revision,kernel_base,kernel_size,kernel_entry,bootloader_name,bootloader_version,command_line,system_table,stack_base,stack_size;
 struct HeartOSPixelMask pixel_mask;
} HeartOSBootInfo;
#endif
