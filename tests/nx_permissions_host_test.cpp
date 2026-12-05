#include "kernel/memory/nx.hpp"
#include "kernel/memory/user_permissions.hpp"

#include <cstdio>

int main()
{
    using namespace Memory::Virtual;
    if (!cpu_reports_nx(0x80000001u, CPUID_NX_EDX_BIT) ||
        cpu_reports_nx(0x80000000u, CPUID_NX_EDX_BIT) ||
        cpu_reports_nx(0x80000001u, 0) ||
        !nx_is_enabled(enable_nx_in_efer(0x501u)) ||
        enable_nx_in_efer(0x501u) != (0x501u | EFER_NXE_BIT) ||
        !valid_user_page_permissions(USER_PAGE_READ) ||
        !valid_user_page_permissions(USER_PAGE_READ_WRITE) ||
        !valid_user_page_permissions(USER_PAGE_READ_EXECUTE) ||
        valid_user_page_permissions(USER_PAGE_READ_WRITE | UserPageExecute) ||
        valid_user_page_permissions(UserPageWrite) ||
        valid_user_page_permissions(0x80u))
    {
        std::fputs("FAIL: NX capability gating or safe user permission validation\n",
                   stderr);
        return 1;
    }
    std::puts("PASS: NX feature gating, EFER preservation, and user W^X policy");
    return 0;
}
