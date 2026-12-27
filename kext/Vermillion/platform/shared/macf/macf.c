//
//  macf.c
//  Vermillion
//
//  Created by Requis on 22/12/26.
//

#include <sys/proc.h>
#include <kern/cs_blobs.h>
#include <kern/task.h>
#include <string.h>

#include "platform/shared/macf/macf.h"
#include "platform/shared/execmatch/execmatch.h"
#include "platform/shared/loader/loader.h"
#include "platform/shared/osver/osver.h"
#include "platform/shared/policylist/policylist.h"
#include "platform/shared/sbswap/sbswap.h"

#define SANDBOX_POLICY_NAME "Sandbox"

static struct mac_policy_ops g_ops;
static mac_policy_handle_t g_handle;

static struct mac_policy_conf g_conf = {
    .mpc_name = VRM_POLICY_NAME,
    .mpc_fullname = "Vermillion",
    .mpc_ops = &g_ops,
};

int macf_check_execve(kauth_cred_t old_cred, struct vnode *vp, off_t offset, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, struct proc *p, void *macpolicyattr, size_t macpolicyattrlen) {
    return execmatch_find(p, vp, offset) != 0 || sbswap_is_exempt(proc_pid(p));
}

int macf_launch(struct proc *p, struct vnode *vp, off_t offset, kauth_cred_t new_cred) {
    int found = execmatch_find(p, vp, offset);

    sbswap_launch(proc_pid(p), (found & EXECMATCH_UNSANDBOX) != 0, new_cred);

    return found;
}

int macf_execve(kauth_cred_t old_cred, kauth_cred_t new_cred, struct proc *p, struct vnode *vp, off_t offset, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, u_int *csflags, void *macpolicyattr, size_t macpolicyattrlen, int *disjointp) {
    if ((macf_launch(p, vp, offset, new_cred) & EXECMATCH_TWEAKS) != 0) {
        macf_relax_signing(csflags);
    }

    return 0;
}

static boolean_t is_sandbox(const struct mac_policy_conf *policy) {
    return strcmp(policy->mpc_name, SANDBOX_POLICY_NAME) == 0;
}

static void hook_exec_complete(struct proc *p) {
    (void)execmatch_inject(p, current_task());
}

static void hook_exit(struct proc *p) {
    execmatch_drop(p);
}

static void hook_fork(kauth_cred_t cred, struct proc *child) {
    execmatch_drop(child);
    sbswap_fork(child, cred);
}

static void hook_label_update(kauth_cred_t cred, struct label *newlabel) {
    sbswap_label_update(cred);
}

static int hook_policy_syscall(struct proc *p, int call, user_addr_t arg) {
    if (call == VRM_SIGNAL_LOG) {
        execmatch_log(p, arg);
    } else if (!osver_checks_mac_syscall()) {
        execmatch_signal(p, call);
    }

    return 0;
}

static int hook_check_syscall_mac(struct proc *p, const char *policy, int call) {
    if (strcmp(policy, VRM_POLICY_NAME) == 0) {
        execmatch_signal(p, call);
    }

    return 0;
}

void macf_relax_signing(u_int *csflags) {
    *csflags &= ~(CS_KILL | CS_HARD | CS_ENFORCEMENT | CS_REQUIRE_LV);
}

void macf_use_exec_complete(struct mac_policy_ops *ops) {
    ops->cred_check_label_update_execve = macf_check_execve;
    ops->cred_label_update_execve = macf_execve;
    ops->proc_notify_exec_complete = hook_exec_complete;
}

int macf_register(void) {
    macf_arch_hooks(&g_ops);
    g_ops.cred_label_associate_fork = hook_fork;
    g_ops.cred_label_update = hook_label_update;
    g_ops.policy_syscall = hook_policy_syscall;

    if (osver_notifies_exit()) {
        g_ops.proc_notify_exit = hook_exit;
    }

    if (osver_checks_mac_syscall()) {
        g_ops.proc_check_syscall_mac = hook_check_syscall_mac;
    }

    int error = mac_policy_register(&g_conf, &g_handle, NULL);

    if (error == 0) {
        policylist_init(&g_conf, g_handle);
        sbswap_enable(policylist_find_earlier(is_sandbox));
        macf_arch_registered(&g_ops);
    }

    return error;
}
