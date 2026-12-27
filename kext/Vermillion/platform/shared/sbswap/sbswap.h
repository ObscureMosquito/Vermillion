//
//  sbswap.h
//  Vermillion
//
//  Created by Requis on 24/12/26.
//

#ifndef VERMILLION_SBSWAP_H
#define VERMILLION_SBSWAP_H

#include <mach/boolean.h>
#include <sys/kauth.h>

struct inject_slots;
struct mac_policy_conf;
struct proc;

void sbswap_init(void);
void sbswap_enable(const struct mac_policy_conf *sandbox);
boolean_t sbswap_arm(int pid, const struct inject_slots *slots);
boolean_t sbswap_is_loading(int pid);
boolean_t sbswap_take_slots(int pid, struct inject_slots *slots);
void sbswap_lift(struct proc *p);
void sbswap_drop(int pid);
void sbswap_restore(struct proc *p);
void sbswap_fork(struct proc *child, kauth_cred_t child_cred);
boolean_t sbswap_is_exempt(int pid);
void sbswap_launch(int pid, boolean_t exempt, kauth_cred_t new_cred);
void sbswap_launch_later(int pid, boolean_t exempt);
void sbswap_launch_now(kauth_cred_t new_cred);
void sbswap_label_update(kauth_cred_t cred);

#endif
