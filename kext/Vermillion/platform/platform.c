//
//  platform.c
//  Vermillion
//
//  Created by Requis on 24/8/26.
//

#include "platform/platform.h"
#include "platform/platform_arch.h"
#include "platform/shared/dlresolve/dlresolve.h"
#include "platform/shared/execmatch/execmatch.h"
#include "platform/shared/kernelcall/kernelcall.h"
#include "platform/shared/macf/macf.h"
#include "platform/shared/manifest/manifest.h"
#include "platform/shared/sbswap/sbswap.h"
#include "shared/vrmlog.h"

boolean_t platform_init(void) {
    kernelcall_init();
    dlresolve_init();
    manifest_init();
    sbswap_init();
    execmatch_init();
    platform_arch_init();

    int error = macf_register();

    if (error != 0) {
        VRMLOG("mac_policy_register failed: %d", error);

        return FALSE;
    }

    platform_arch_start();
    manifest_reload_register();

    return TRUE;
}
