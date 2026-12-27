//
//  macf.c
//  Vermillion
//
//  Created by Requis on 6/12/26.
//

#if __arm64__

#include "platform/shared/macf/macf.h"

void macf_arch_hooks(struct mac_policy_ops *ops) {
    macf_use_exec_complete(ops);
}

void macf_arch_registered(struct mac_policy_ops *ops) {
}

#endif
