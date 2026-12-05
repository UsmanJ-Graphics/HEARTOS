#pragma once

#include <stdint.h>

namespace Memory
{
namespace Virtual
{
    enum UserPagePermission : uint8_t
    {
        UserPageRead = 1u << 0,
        UserPageWrite = 1u << 1,
        UserPageExecute = 1u << 2
    };

    using UserPagePermissions = uint8_t;

    constexpr UserPagePermissions USER_PAGE_READ = UserPageRead;
    constexpr UserPagePermissions USER_PAGE_READ_WRITE =
        UserPageRead | UserPageWrite;
    constexpr UserPagePermissions USER_PAGE_READ_EXECUTE =
        UserPageRead | UserPageExecute;

    constexpr bool valid_user_page_permissions(UserPagePermissions permissions)
    {
        return (permissions & UserPageRead) != 0 &&
            (permissions & ~(UserPageRead | UserPageWrite | UserPageExecute)) == 0 &&
            (permissions & (UserPageWrite | UserPageExecute)) !=
                (UserPageWrite | UserPageExecute);
    }

    constexpr bool user_page_permission_has(UserPagePermissions permissions,
                                             UserPagePermission permission)
    {
        return (permissions & static_cast<UserPagePermissions>(permission)) != 0;
    }
}
}
