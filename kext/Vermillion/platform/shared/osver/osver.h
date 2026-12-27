//
//  osver.h
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#ifndef VERMILLION_OSVER_H
#define VERMILLION_OSVER_H

#include <mach/boolean.h>

enum {
    VRM_EXECVE_ABI_V1 = 0,
    VRM_EXECVE_ABI_V2,
    VRM_EXECVE_ABI_V3,
    VRM_EXECVE_ABI_V3_NOTIFY,
    VRM_EXECVE_ABI_V3_STARTED,
    VRM_EXECVE_ABI_V4
};

int osver_era(void);
boolean_t osver_dyld2_only(void);
boolean_t osver_cache_mapped_at_launch(void);
boolean_t osver_dyld_has_dlopen(void);
boolean_t osver_entry_from_closure(void);
boolean_t osver_notifies_exit(void);
boolean_t osver_checks_mac_syscall(void);

#endif
