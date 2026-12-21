#pragma once

#include <stddef.h>
#include <stdint.h>
#include "../../include/heartos_ipc.h"
#include "../../include/heartos_syscall.h"
#include "../filesystem/vfs.hpp"
#include "../security/capabilities.hpp"
#include "user_process_policy.hpp"

namespace IPC { using Message = HeartOSIPCMessage; }

namespace Memory { namespace Virtual { struct AddressSpace; } }

namespace Process
{
    namespace WinAPI { struct TrackedRegion; struct CookedLine; }
    // Current user process only; valid while its single guest thread runs.
    WinAPI::CookedLine* current_cooked_line();
    constexpr size_t MAX_PROCESSES = 16;
    constexpr uint32_t FIRST_FILE_DESCRIPTOR = 3;
    constexpr size_t MAX_LOCAL_ATOMS = 32;
    constexpr size_t MAX_LOCAL_ATOM_NAME_LENGTH = 255;
    constexpr uint16_t FIRST_LOCAL_ATOM = 0xC000;
    constexpr size_t MAX_PROCESS_EVENTS = 16;
    constexpr size_t MAX_LOCAL_MUTEX_NAME_LENGTH = 127;
    constexpr size_t MAX_PROCESS_TLS_SLOTS = 64;
    constexpr size_t MAX_PROCESS_THREADS = 8;
    constexpr uint32_t FIRST_THREAD_HANDLE = 0x200;
    constexpr size_t MAX_CRT_LOCKS = 36;
    constexpr size_t USER_THREAD_STACK_PAGES = 4;
    constexpr uint32_t FIRST_EVENT_HANDLE = 0x100;
    constexpr int32_t EVENT_WAIT_OBJECT_0 = 0;
    constexpr int32_t EVENT_WAIT_TIMEOUT = 258;
    constexpr uint32_t EVENT_WAIT_INFINITE = 0xFFFFFFFFu;
    constexpr uint32_t SYNCHRONIZATION_WAIT_FAILED = 0xFFFFFFFFu;
    constexpr int32_t PROTECT_TERMINATION_EXIT_CODE =
        HEARTOS_EXIT_PROTECT_TERMINATED;
    constexpr int32_t USER_FAULT_EXIT_CODE = HEARTOS_EXIT_USER_FAULT;

    enum class State : uint8_t
    {
        Unused,
        Starting,
        Ready,
        Running,
        Blocked,
        Exited
    };

    using Entry = int32_t (*)(void* argument);

    struct ProcessInfo
    {
        uint64_t id;
        uint64_t parent_id;
        uint64_t main_thread_id;
        uint64_t address_space_root;
        State state;
        int32_t exit_code;
    };

    /* Win64 RTL_CRITICAL_SECTION layout. HeartOS keeps the bounded state in
       the caller's private address space and does not allocate debug/wait data. */
    struct Win64CriticalSection
    {
        uint64_t debug_info;
        int32_t lock_count;
        int32_t recursion_count;
        uint64_t owning_thread;
        uint64_t lock_semaphore;
        uint64_t spin_count;
    };

    static_assert(offsetof(Win64CriticalSection, debug_info) == 0 &&
                  offsetof(Win64CriticalSection, lock_count) == 8 &&
                  offsetof(Win64CriticalSection, recursion_count) == 12 &&
                  offsetof(Win64CriticalSection, owning_thread) == 16 &&
                  offsetof(Win64CriticalSection, lock_semaphore) == 24 &&
                  offsetof(Win64CriticalSection, spin_count) == 32 &&
                  sizeof(Win64CriticalSection) == 40,
                  "Win64 CRITICAL_SECTION layout changed");

    bool initialize();
    /* Clones the active kernel mappings; requires virtual memory initialized. */
    bool create_kernel_process(Entry entry, void* argument,
                              uint64_t* process_id);
    /* Launches mapped ring-3 code in its own process slot. Multiple user
       processes may be live together. Success transfers address-space ownership.
       Optional GS base and initial regions are kernel-loader metadata, not
       guest-provided pointers. Regions are copied before queuing the thread. */
    bool create_user_process(Memory::Virtual::AddressSpace* address_space,
                             uint64_t user_entry, uint64_t user_stack_top,
                             uint64_t* process_id, UserProcessKind kind,
                             uint64_t user_gs_base = 0,
                             const WinAPI::TrackedRegion* initial_regions = nullptr,
                             size_t initial_region_count = 0,
                             uint64_t initial_pe_image_base = 0);
    bool is_untrusted_application(uint64_t process_id);
    bool current_is_untrusted_application();
    /* True only for the current process when it was created as a startup
       self-test that is expected to fault in ring 3. */
    bool current_expects_user_fault_self_test();
    bool get_capabilities(uint64_t process_id,
                          Security::CapabilitySet* capabilities);
    bool wait_for_process(uint64_t process_id, int32_t* exit_code = nullptr);
    bool get_info(uint64_t process_id, ProcessInfo* info);
    uint64_t active_count();
    /* Nonblocking; sender ID is taken from the currently running process. */
    bool send_message(uint64_t recipient_id, const IPC::Message* message);
    /* Receives only from the current process's mailbox. */
    bool receive_message(IPC::Message* message);
    /* File descriptors are private to the currently running process. */
    int32_t open_file(const char* path, uint32_t flags);
    int64_t read_file(uint32_t descriptor, void* buffer, size_t length);
    int64_t write_file(uint32_t descriptor, const void* buffer, size_t length);
    int32_t seek_file(uint32_t descriptor, size_t offset);
    int64_t seek_file_from(uint32_t descriptor, int64_t offset,
                           VFS::SeekOrigin origin);
    /* Size of the file behind one of the current process's descriptors. */
    int64_t get_file_size(uint32_t descriptor);
    int32_t validate_fdopen(uint32_t descriptor, uint32_t flags);
    int32_t close_file(uint32_t descriptor);
    /* Fixed-capacity per-process local string atom table (0xC000..0xC01F). */
    int32_t add_local_atom(const char* name);
    int32_t find_local_atom(const char* name);
    int32_t get_local_atom_name(uint16_t atom, char* buffer,
                                int32_t buffer_size);
    /* Fixed-capacity per-process unnamed sync objects and handles (0x100..0x10F). */
    int32_t create_local_event(bool manual_reset, bool initial_state);
    int32_t set_local_event(uint32_t handle);
    int32_t reset_local_event(uint32_t handle);
    int32_t close_local_event(uint32_t handle);
    /* Handle flags are zero for supported handles; only local sync objects
       can be duplicated, and aliases share the same object state/lifetime. */
    int32_t get_handle_information(uint32_t handle, uint32_t* flags);
    int32_t duplicate_local_sync_handle(uint32_t source_handle);
    int32_t duplicate_current_thread_handle();
    int32_t get_user_thread_priority(uint64_t handle, int32_t* out_priority);
    int32_t try_wait_local_event(uint32_t handle);
    /* Fixed-capacity per-process local mutex/semaphore objects (mutexes may
       carry a bounded process-local case-sensitive name). */
    int32_t create_local_mutex(bool initially_owned,
                               const char* name = nullptr,
                               bool* already_exists = nullptr);
    int32_t release_local_mutex(uint32_t handle);
    int32_t create_local_semaphore(uint32_t initial_count,
                                   uint32_t maximum_count);
    int32_t release_local_semaphore(uint32_t handle, uint32_t release_count,
                                    uint32_t* previous_count);
    int32_t try_wait_synchronization_object(uint32_t handle);
    int32_t try_wait_synchronization_objects(const uint32_t* handles,
                                             size_t count, bool wait_all);
    /* The state is embedded in caller-owned, process-private Win64 memory.
       Errors are negative errno values; these APIs allocate no kernel metadata. */
    int32_t initialize_critical_section(uint64_t user_address);
    int32_t delete_critical_section(uint64_t user_address);
    int32_t enter_critical_section(uint64_t user_address);
    int32_t leave_critical_section(uint64_t user_address);
    int32_t try_enter_critical_section(uint64_t user_address);
    int64_t set_critical_section_spin_count(uint64_t user_address,
                                            uint32_t spin_count);
    /* Bounded process-private TLS indexes with values stored per scheduler
       thread. Indexes are reclaimed when the owning process is cleared. */
    int32_t allocate_local_tls_index();
    int32_t get_local_tls_value(uint32_t index, uint64_t* value);
    int32_t set_local_tls_value(uint32_t index, uint64_t value);
    /* Phase 18: Windows x64 runtime metadata, user threads, contexts, CRT locks
       and AMD64 unwind helpers. All pointers are validated kernel-side. */
    void set_process_exception_metadata(uint64_t process_id,
                                        uint64_t image_base,
                                        uint32_t image_size,
                                        uint32_t exception_rva,
                                        uint32_t exception_size);
    void set_process_peb_address(uint64_t process_id, uint64_t peb_va);
    int32_t create_user_thread(uint64_t entry, uint64_t argument,
                               uint64_t* out_handle, uint32_t* out_tid);
    [[noreturn]] void exit_user_thread(int32_t exit_code);
    int32_t get_exit_code_thread(uint32_t handle, uint32_t* out_code);
    int32_t suspend_user_thread(uint32_t handle, uint32_t* out_prev_count);
    int32_t resume_user_thread(uint32_t handle, uint32_t* out_prev_count);
    int32_t set_user_thread_priority(uint32_t handle, int32_t win_priority);
    int32_t get_user_thread_context(uint32_t handle, uint64_t user_ctx_ptr);
    int32_t set_user_thread_context(uint32_t handle, uint64_t user_ctx_ptr);
    int32_t crt_lock(int32_t lock_num);
    int32_t crt_unlock(int32_t lock_num);
    int32_t rtl_lookup_function_entry(uint64_t control_pc,
                                      uint64_t* out_image_base,
                                      uint64_t out_rf_ptr);
    int32_t rtl_add_function_table(uint64_t table_va, uint32_t entry_count,
                                   uint64_t base_address);
    int32_t rtl_virtual_unwind(uint32_t handler_type, uint64_t image_base,
                               uint64_t control_pc, uint64_t entry_va,
                               uint64_t ctx_va, uint64_t out_triple_va);
    /* Phase 19: process-local module manager, dynamic DLL loader,
       file mappings, overlapped result validation, and bounded registry. */
    void register_main_module(uint64_t process_id, const char* path,
                              uint64_t image_base, uint32_t image_size,
                              uint64_t entry_va, uint32_t export_rva,
                              uint32_t export_size, uint64_t stub_base);
    int32_t load_library_for_current(const char* path, uint32_t flags,
                                     uint64_t out_init_info_va);
    int32_t free_library_for_current(uint64_t hmodule, uint64_t out_detach_va,
                                     uint32_t phase);
    int32_t get_module_handle_ex_for_current(uint32_t flags,
                                             uint64_t name_or_addr,
                                             uint64_t out_hmodule_va,
                                             bool is_wide);
    int32_t disable_thread_library_calls_for_current(uint64_t hmodule);
    int64_t get_proc_address_ex_for_current(uint64_t hmodule,
                                            uint64_t name_or_ordinal);
    int64_t create_file_mapping_for_current(uint64_t hfile, uint32_t protect,
                                            uint64_t max_size,
                                            const char* name);
    int64_t open_file_mapping_for_current(uint32_t access, const char* name);
    int64_t map_view_of_file_for_current(uint64_t hmap, uint32_t access,
                                        uint64_t offset, uint64_t bytes);
    int32_t unmap_view_of_file_for_current(uint64_t base);
    int32_t flush_view_of_file_for_current(uint64_t base, uint64_t bytes);
    int32_t get_overlapped_result_for_current(uint64_t hfile,
                                              uint64_t overlapped_va,
                                              uint64_t bytes_va, bool wait);
    int32_t reg_open_or_create_for_current(uint64_t hkey, const char* subkey,
                                           uint32_t flags,
                                           uint64_t out_hkey_va);
    int32_t reg_query_value_for_current(uint64_t hkey, const char* name,
                                        uint64_t out_type_va,
                                        uint64_t req_bundle_va);
    int32_t reg_set_value_for_current(uint64_t hkey, const char* name,
                                      uint32_t type, uint64_t req_bundle_va);
    int32_t reg_delete_value_for_current(uint64_t hkey, const char* name);
    int32_t reg_enum_for_current(uint64_t hkey, uint32_t index, bool is_value,
                                 uint64_t req_bundle_va);
    uint64_t current_id();
    void record_current_cpu_tick();
    uint64_t current_cpu_ticks();
    Security::CapabilitySet current_capabilities();
    /* Bounded private RW pages for untrusted applications; free by base. */
    uint64_t allocate_user_memory(size_t size);
    /* Resize a current-process allocation, preserving old contents on failure. */
    uint64_t reallocate_user_memory(uint64_t base, size_t new_size);
    bool free_user_memory(uint64_t base);
    /* Resolve a valid non-present read/write fault in the current process's
       reserved anonymous memory region. */
    bool resolve_user_memory_fault(uint64_t address, uint64_t error_code);
    bool self_test();
}
