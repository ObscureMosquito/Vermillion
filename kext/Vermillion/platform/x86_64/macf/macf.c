//
//  macf.c
//  Vermillion
//
//  Created by Requis on 19/12/26.
//

#if __x86_64__

#include <mach/machine.h>
#include <sys/proc.h>

#include "platform/shared/macf/macf.h"
#include "platform/shared/osver/osver.h"
#include "platform/x86_64/proctask/proctask.h"
#include "platform/shared/execmatch/execmatch.h"
#include "platform/shared/manifest/manifest.h"
#include "platform/shared/policylist/policylist.h"
#include "platform/shared/sbswap/sbswap.h"
#include "platform/shared/vmacho/vmacho.h"

typedef int check_execve_v1_t(kauth_cred_t old_cred, struct vnode *vp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, struct proc *p);

static check_execve_v1_t *g_first_check;

static off_t classic_offset(struct vnode *vp, struct proc *p) {
    if (!manifest_has_dylib_rules()) {

        return 0;
    }

    return vmacho_slice_offset(vp, proc_is64bit(p) ? CPU_TYPE_X86_64 : CPU_TYPE_I386);
}

static int hook_check_execve_v1(kauth_cred_t old_cred, struct vnode *vp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, struct proc *p) {
    int found = execmatch_find(p, vp, classic_offset(vp, p));
    boolean_t exempt = (found & EXECMATCH_UNSANDBOX) != 0;

    sbswap_launch_later(proc_pid(p), exempt);

    if (found != 0) {
        (void)execmatch_inject(p, proctask_get(p));
    }

    return exempt;
}

static int hook_first_check_execve_v1(kauth_cred_t old_cred, struct vnode *vp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, struct proc *p) {
    int changes = hook_check_execve_v1(old_cred, vp, vnodelabel, scriptvnodelabel, execlabel, p);

    return changes | g_first_check(old_cred, vp, vnodelabel, scriptvnodelabel, execlabel, p);
}

static boolean_t checks_execve(const struct mac_policy_conf *policy) {
    return policy->mpc_ops->cred_check_label_update_execve != NULL;
}

static void hook_execve_v1(kauth_cred_t old_cred, kauth_cred_t new_cred, struct vnode *vp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, int *disjointp) {
    sbswap_launch_now(new_cred);
}

static int hook_check_execve_v2(kauth_cred_t old_cred, struct vnode *vp, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, struct proc *p, void *macpolicyattr, size_t macpolicyattrlen) {
    return macf_check_execve(old_cred, vp, classic_offset(vp, p), scriptvp, vnodelabel, scriptvnodelabel, execlabel, p, macpolicyattr, macpolicyattrlen);
}

static void hook_execve_v2(kauth_cred_t old_cred, kauth_cred_t new_cred, struct proc *p, struct vnode *vp, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, void *macpolicyattr, size_t macpolicyattrlen, int *disjointp) {
    if (macf_launch(p, vp, classic_offset(vp, p), new_cred) != 0) {
        (void)execmatch_inject(p, proctask_get(p));
    }
}

static int hook_execve_v3(kauth_cred_t old_cred, kauth_cred_t new_cred, struct proc *p, struct vnode *vp, off_t offset, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, u_int *csflags, void *macpolicyattr, size_t macpolicyattrlen, int *disjointp) {
    if (macf_launch(p, vp, offset, new_cred) != 0 && execmatch_inject(p, proctask_get(p))) {
        macf_relax_signing(csflags);
    }

    return 0;
}

static int hook_check_execve_v3_notify(kauth_cred_t old_cred, struct vnode *vp, off_t offset, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, struct proc *p, void *macpolicyattr, size_t macpolicyattrlen) {
    execmatch_forget_launch();

    return macf_check_execve(old_cred, vp, offset, scriptvp, vnodelabel, scriptvnodelabel, execlabel, p, macpolicyattr, macpolicyattrlen);
}

static int hook_execve_v3_notify(kauth_cred_t old_cred, kauth_cred_t new_cred, struct proc *p, struct vnode *vp, off_t offset, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, u_int *csflags, void *macpolicyattr, size_t macpolicyattrlen, int *disjointp) {
    execmatch_forget_launch();

    int found = macf_launch(p, vp, offset, new_cred);

    if (found != 0) {
        execmatch_await_launch(p, proctask_get(p));
    }

    if ((found & EXECMATCH_TWEAKS) != 0) {
        macf_relax_signing(csflags);
    }

    return 0;
}

static int hook_check_get_cs_info(kauth_cred_t cred, struct proc *target, unsigned int op) {
    if (proc_pid(target) == proc_selfpid()) {
        execmatch_inject_started(target);
    }

    return 0;
}

void macf_arch_hooks(struct mac_policy_ops *ops) {
    switch (osver_era()) {
        case VRM_EXECVE_ABI_V1:
            ops->cred_label_update_execve = (void *)hook_execve_v1;
            break;
        case VRM_EXECVE_ABI_V2:
            ops->cred_check_label_update_execve = (void *)hook_check_execve_v2;
            ops->cred_label_update_execve = (void *)hook_execve_v2;
            break;
        case VRM_EXECVE_ABI_V3:
            ops->cred_check_label_update_execve = macf_check_execve;
            ops->cred_label_update_execve = hook_execve_v3;
            break;
        case VRM_EXECVE_ABI_V3_NOTIFY:
            ops->cred_check_label_update_execve = hook_check_execve_v3_notify;
            ops->cred_label_update_execve = hook_execve_v3_notify;
            break;
        case VRM_EXECVE_ABI_V3_STARTED:
            ops->cred_check_label_update_execve = macf_check_execve;
            ops->cred_label_update_execve = macf_execve;
            ops->proc_check_get_cs_info = hook_check_get_cs_info;
            break;
        default:
            macf_use_exec_complete(ops);
            break;
    }
}

void macf_arch_registered(struct mac_policy_ops *ops) {
    if (osver_era() != VRM_EXECVE_ABI_V1) {

        return;
    }

    const struct mac_policy_conf *first = policylist_find_earlier(checks_execve);

    if (first == NULL) {
        ops->cred_check_label_update_execve = (void *)hook_check_execve_v1;

        return;
    }

    struct mac_policy_ops *first_ops = (struct mac_policy_ops *)first->mpc_ops;

    g_first_check = (void *)first_ops->cred_check_label_update_execve;
    __atomic_store_n(&first_ops->cred_check_label_update_execve, (void *)hook_first_check_execve_v1, __ATOMIC_RELEASE);
}

#endif
