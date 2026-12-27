//
//  umem.cpp
//  Vermillion
//
//  Created by Requis on 20/12/26.
//

#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/libkern.h>
#include <kern/task.h>

#include "platform/shared/umem/umem.h"

static IOMemoryDescriptor *remote_prepare(task_t task, mach_vm_address_t va, size_t len, IODirection direction) {
    IOMemoryDescriptor *md = IOMemoryDescriptor::withAddressRange(va, len, direction, task);

    if (md == NULL) {

        return NULL;
    }

    if (md->prepare(direction) != kIOReturnSuccess) {
        md->release();

        return NULL;
    }

    return md;
}

static void remote_finish(IOMemoryDescriptor *md, IODirection direction) {
    md->complete(direction);
    md->release();
}

boolean_t umem_read(task_t task, mach_vm_address_t va, void *buf, size_t len) {
    if (task == current_task()) {

        return copyin(va, buf, len) == 0;
    }

    IOMemoryDescriptor *md = remote_prepare(task, va, len, kIODirectionOut);

    if (md == NULL) {

        return FALSE;
    }

    IOByteCount done = md->readBytes(0, buf, len);

    remote_finish(md, kIODirectionOut);

    return done == len;
}

boolean_t umem_write(task_t task, mach_vm_address_t va, const void *buf, size_t len) {
    if (task == current_task()) {

        return copyout(buf, va, len) == 0;
    }

    IOMemoryDescriptor *md = remote_prepare(task, va, len, kIODirectionIn);

    if (md == NULL) {

        return FALSE;
    }

    IOByteCount done = md->writeBytes(0, buf, len);

    remote_finish(md, kIODirectionIn);

    return done == len;
}
