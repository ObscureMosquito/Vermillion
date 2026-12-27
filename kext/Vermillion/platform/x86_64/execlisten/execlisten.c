//
//  execlisten.c
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#if __x86_64__

#include <stdint.h>
#include <sys/kauth.h>

#include "platform/x86_64/execlisten/execlisten.h"
#include "platform/shared/execmatch/execmatch.h"
#include "shared/vrmlog.h"

#pragma clang diagnostic ignored "-Wdeprecated-declarations"

static int on_file_operation(kauth_cred_t cred, void *data, kauth_action_t action, uintptr_t arg0, uintptr_t arg1, uintptr_t arg2, uintptr_t arg3) {
    if (action == KAUTH_FILEOP_EXEC) {
        execmatch_inject_launched();
    }

    return KAUTH_RESULT_DEFER;
}

void execlisten_start(void) {
    if (kauth_listen_scope(KAUTH_SCOPE_FILEOP, on_file_operation, NULL) == NULL) {
        VRMLOG("exec notification not available, tweaks will not load.");
    }
}

#endif
