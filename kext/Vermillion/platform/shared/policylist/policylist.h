//
//  policylist.h
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#ifndef VERMILLION_POLICYLIST_H
#define VERMILLION_POLICYLIST_H

#include "platform/shared/macf/macf.h"

typedef boolean_t (*policy_test_t)(const struct mac_policy_conf *policy);

void policylist_init(const struct mac_policy_conf *own, mac_policy_handle_t own_handle);
const struct mac_policy_conf *policylist_find_earlier(policy_test_t test);

#endif
