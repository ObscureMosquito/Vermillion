//
//  arch_init.c
//  Vermillion
//
//  Created by Requis on 24/8/26.
//

#if __x86_64__

#include "platform/platform_arch.h"
#include "platform/x86_64/execlisten/execlisten.h"
#include "platform/shared/osver/osver.h"
#include "platform/x86_64/proctask/proctask.h"

void platform_arch_init(void) {
    if (osver_era() < VRM_EXECVE_ABI_V3_STARTED) {
        proctask_init();
    }
}

void platform_arch_start(void) {
    if (osver_era() == VRM_EXECVE_ABI_V3_NOTIFY) {
        execlisten_start();
    }
}

#endif
