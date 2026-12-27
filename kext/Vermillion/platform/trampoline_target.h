//
//  trampoline_target.h
//  Vermillion
//
//  Created by Requis on 22/12/26.
//

#ifndef VERMILLION_TRAMPOLINE_TARGET_H
#define VERMILLION_TRAMPOLINE_TARGET_H

#include <stddef.h>
#include <stdint.h>

#define USER_SYS_MAC_SYSCALL 381

struct trampoline_target {
    uint64_t stub_va;
    uint64_t dlopen_slot_va;
    uint64_t dlsym_slot_va;
    uint64_t loader_path_va;
    uint64_t symname_va;
    uint64_t payload_va;
    uint64_t policy_name_va;
    uint64_t ep_va;
    const uint8_t *orig;
    size_t displaced;
};

#endif
