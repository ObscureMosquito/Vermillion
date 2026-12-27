//
//  osver.c
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#include <libkern/version.h>

#include "platform/shared/osver/osver.h"

#define MOUNTAIN_LION 12
#define MAVERICKS 13
#define EL_CAPITAN 15
#define SIERRA 16
#define HIGH_SIERRA 17
#define BIG_SUR 20
#define MONTEREY 21

#define EL_CAPITAN_MINOR_WITH_LATE_MAP 4
#define EL_CAPITAN_MINOR_WITH_CS_INFO_CHECK 6

static int era_v3(void) {
    if (version_major < EL_CAPITAN || (version_major == EL_CAPITAN && version_minor < EL_CAPITAN_MINOR_WITH_LATE_MAP)) {

        return VRM_EXECVE_ABI_V3;
    }

    if (version_major == EL_CAPITAN && version_minor < EL_CAPITAN_MINOR_WITH_CS_INFO_CHECK) {

        return VRM_EXECVE_ABI_V3_NOTIFY;
    }

    return VRM_EXECVE_ABI_V3_STARTED;
}

int osver_era(void) {
    if (version_major <= MOUNTAIN_LION) {

        return VRM_EXECVE_ABI_V1;
    }

    if (version_major == MAVERICKS) {

        return VRM_EXECVE_ABI_V2;
    }

    return version_major <= HIGH_SIERRA ? era_v3() : VRM_EXECVE_ABI_V4;
}

boolean_t osver_dyld2_only(void) {
    return version_major <= SIERRA;
}

boolean_t osver_cache_mapped_at_launch(void) {
    return version_major < BIG_SUR;
}

boolean_t osver_dyld_has_dlopen(void) {
    return version_major <= BIG_SUR;
}

boolean_t osver_entry_from_closure(void) {
    return version_major >= HIGH_SIERRA && version_major <= BIG_SUR;
}

boolean_t osver_notifies_exit(void) {
    return version_major >= HIGH_SIERRA;
}

boolean_t osver_checks_mac_syscall(void) {
    return version_major >= MONTEREY;
}
