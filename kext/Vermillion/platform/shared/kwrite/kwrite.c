//
//  kwrite.c
//  Vermillion
//
//  Created by Requis on 13/12/26.
//

#include <mach/mach_types.h>
#include <mach/vm_prot.h>
#include <mach/vm_map.h>
#include <libkern/libkern.h>

#include "platform/shared/kwrite/kwrite.h"
#include "platform/shared/umem/umem.h"
#include "shared/vrmlog.h"

boolean_t kwrite_exec(task_t task, uint64_t dest_va, const void *buf, size_t len) {
    vm_map_t map = get_task_map(task);
    kern_return_t kp = vm_protect(map, dest_va, len, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);

    if (kp != 0) {
        VRMLOG("kwrite: vm_protect RW+COPY failed=%d.", kp);

        return FALSE;
    }

    boolean_t written = umem_write(task, dest_va, buf, len);

    kp = vm_protect(map, dest_va, len, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kp != 0) {
        VRMLOG("kwrite: vm_protect RX failed=%d.", kp);

        return FALSE;
    }

    if (!written) {
        VRMLOG("kwrite: write failed at 0x%llx.", dest_va);

        return FALSE;
    }

    VRMTRACE("kwrite: wrote %lu bytes at 0x%llx.", (unsigned long)len, dest_va);

    return TRUE;
}
