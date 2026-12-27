//
//  macf.h
//  Vermillion
//
//  Created by Requis on 22/12/26.
//

#ifndef VERMILLION_MACF_H
#define VERMILLION_MACF_H

#include <sys/types.h>
#include <sys/kauth.h>

#define MAC_POLICY_OPS_SLOTS 1024

enum {
    SLOT_CRED_CHECK_LABEL_UPDATE_EXECVE = 6,
    SLOT_CRED_LABEL_ASSOCIATE_FORK = 9,
    SLOT_CRED_LABEL_ASSOCIATE = 11,
    SLOT_CRED_LABEL_UPDATE_EXECVE = 18,
    SLOT_CRED_LABEL_UPDATE = 19,
    SLOT_PROC_CHECK_SYSCALL_MAC = 113,
    SLOT_POLICY_SYSCALL = 117,
    SLOT_PROC_NOTIFY_EXEC_COMPLETE = 122,
    SLOT_PROC_NOTIFY_EXIT = 243,
    SLOT_PROC_CHECK_GET_CS_INFO = 249
};

struct proc;
struct vnode;
struct label;

typedef int mpo_cred_check_label_update_execve_t(kauth_cred_t old_cred, struct vnode *vp, off_t offset, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, struct proc *p, void *macpolicyattr, size_t macpolicyattrlen);
typedef int mpo_cred_label_update_execve_t(kauth_cred_t old_cred, kauth_cred_t new_cred, struct proc *p, struct vnode *vp, off_t offset, struct vnode *scriptvp, struct label *vnodelabel, struct label *scriptvnodelabel, struct label *execlabel, u_int *csflags, void *macpolicyattr, size_t macpolicyattrlen, int *disjointp);
typedef void mpo_cred_label_associate_fork_t(kauth_cred_t cred, struct proc *child);
typedef void mpo_cred_label_associate_t(kauth_cred_t parent_cred, kauth_cred_t child_cred);
typedef void mpo_cred_label_update_t(kauth_cred_t cred, struct label *newlabel);
typedef int mpo_proc_check_syscall_mac_t(struct proc *p, const char *policy, int call);
typedef int mpo_policy_syscall_t(struct proc *p, int call, user_addr_t arg);
typedef void mpo_proc_notify_exec_complete_t(struct proc *p);
typedef void mpo_proc_notify_exit_t(struct proc *p);
typedef int mpo_proc_check_get_cs_info_t(kauth_cred_t cred, struct proc *target, unsigned int op);

struct mac_policy_ops {
    const void *pad_0[SLOT_CRED_CHECK_LABEL_UPDATE_EXECVE];
    mpo_cred_check_label_update_execve_t *cred_check_label_update_execve;
    const void *pad_a[SLOT_CRED_LABEL_ASSOCIATE_FORK - SLOT_CRED_CHECK_LABEL_UPDATE_EXECVE - 1];
    mpo_cred_label_associate_fork_t *cred_label_associate_fork;
    const void *pad_b[SLOT_CRED_LABEL_ASSOCIATE - SLOT_CRED_LABEL_ASSOCIATE_FORK - 1];
    mpo_cred_label_associate_t *cred_label_associate;
    const void *pad_c[SLOT_CRED_LABEL_UPDATE_EXECVE - SLOT_CRED_LABEL_ASSOCIATE - 1];
    mpo_cred_label_update_execve_t *cred_label_update_execve;
    mpo_cred_label_update_t *cred_label_update;
    const void *pad_d[SLOT_PROC_CHECK_SYSCALL_MAC - SLOT_CRED_LABEL_UPDATE - 1];
    mpo_proc_check_syscall_mac_t *proc_check_syscall_mac;
    const void *pad_e[SLOT_POLICY_SYSCALL - SLOT_PROC_CHECK_SYSCALL_MAC - 1];
    mpo_policy_syscall_t *policy_syscall;
    const void *pad_f[SLOT_PROC_NOTIFY_EXEC_COMPLETE - SLOT_POLICY_SYSCALL - 1];
    mpo_proc_notify_exec_complete_t *proc_notify_exec_complete;
    const void *pad_g[SLOT_PROC_NOTIFY_EXIT - SLOT_PROC_NOTIFY_EXEC_COMPLETE - 1];
    mpo_proc_notify_exit_t *proc_notify_exit;
    const void *pad_h[SLOT_PROC_CHECK_GET_CS_INFO - SLOT_PROC_NOTIFY_EXIT - 1];
    mpo_proc_check_get_cs_info_t *proc_check_get_cs_info;
    const void *pad_i[MAC_POLICY_OPS_SLOTS - SLOT_PROC_CHECK_GET_CS_INFO - 1];
};

typedef unsigned int mac_policy_handle_t;

struct mac_policy_conf {
    const char *mpc_name;
    const char *mpc_fullname;
    const char *const *mpc_labelnames;
    unsigned int mpc_labelname_count;
    const struct mac_policy_ops *mpc_ops;
    int mpc_loadtime_flags;
    int *mpc_field_off;
    int mpc_runtime_flags;
    struct mac_policy_conf *mpc_list;
    void *mpc_data;
};

int mac_policy_register(struct mac_policy_conf *mpc, mac_policy_handle_t *handlep, void *xd);

mpo_cred_check_label_update_execve_t macf_check_execve;
mpo_cred_label_update_execve_t macf_execve;
int macf_launch(struct proc *p, struct vnode *vp, off_t offset, kauth_cred_t new_cred);
void macf_relax_signing(u_int *csflags);
void macf_use_exec_complete(struct mac_policy_ops *ops);
void macf_arch_hooks(struct mac_policy_ops *ops);
void macf_arch_registered(struct mac_policy_ops *ops);
int macf_register(void);

#endif
