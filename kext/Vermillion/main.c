//
//  main.c
//  Vermillion
//
//  Created by Requis on 24/8/26.
//

#include <mach/mach_types.h>
#include <pexpert/pexpert.h>

#include "platform/platform.h"
#include "shared/vrmlog.h"

kern_return_t Vermillion_start(kmod_info_t *ki, void *d);
kern_return_t Vermillion_stop(kmod_info_t *ki, void *d);

static boolean_t safe_boot(void) {
    int flag = 0;

    return PE_parse_boot_argn("-x", &flag, sizeof(flag));
}

kern_return_t Vermillion_start(kmod_info_t *ki, void *d) {
    if (safe_boot()) {
        VRMLOG("Safe mode, not loading.");

        return KERN_FAILURE;
    }

    if (!platform_init()) {
        VRMLOG("Vermillion init failed.");

        return KERN_FAILURE;
    }

    VRMLOG("Vermillion loaded.");

    return KERN_SUCCESS;
}

kern_return_t Vermillion_stop(kmod_info_t *ki, void *d) {
    return KERN_FAILURE;
}
