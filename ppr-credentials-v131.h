/* SPDX-License-Identifier: GPL-3.0-or-later
 * Narrow, reversible native-save API context for the current agent only.
 * No firmware offsets, no other processes, no UID changes. No network or
 * live save operations while this context is active.
 */
#ifndef SP_PPR_CREDENTIALS_V131
#define SP_PPR_CREDENTIALS_V131
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#ifndef SP_PPR_CREDENTIAL_TEST
#include <ps5/kernel.h>
#endif
#define PPR_AUTHID UINT64_C(0x4800000000000010)
struct ppr_credentials {
    pid_t pid;
    uint64_t authid;
    uint8_t caps[16];
    bool captured;
};
static bool ppr_cred_matches(const struct ppr_credentials *c, uint64_t authid, const uint8_t caps[16]) {
    uint8_t actual[16];
    return c->captured && c->pid==getpid() &&
        kernel_get_ucred_uid(c->pid)==0 && geteuid()==0 &&
        kernel_get_ucred_authid(c->pid)==authid &&
        kernel_get_ucred_caps(c->pid,actual)==0 && !memcmp(actual,caps,sizeof(actual));
}
static bool ppr_cred_leave(struct ppr_credentials *c) {
    if(!c->captured || c->pid!=getpid())return false;
    uint8_t actual[16];
    /* Restore conservatively even if the previous setter reported failure. */
    if(kernel_get_ucred_caps(c->pid,actual)!=0 || memcmp(actual,c->caps,sizeof(actual))) {
        if(kernel_set_ucred_caps(c->pid,c->caps)!=0)puts("PPR_CONTEXT_CAPS_RESTORE_REPORTED_ERROR");
    }
    if(kernel_get_ucred_authid(c->pid)!=c->authid) {
        if(kernel_set_ucred_authid(c->pid,c->authid)!=0)puts("PPR_CONTEXT_AUTH_RESTORE_REPORTED_ERROR");
    }
    bool ok=ppr_cred_matches(c,c->authid,c->caps);
    if(ok){memset(c,0,sizeof(*c));puts("PPR_CONTEXT_RESTORED");}
    return ok;
}
/* 1: native context verified; 0: no change or verified reversal; -1: uncertain. */
static int ppr_cred_enter(struct ppr_credentials *c) {
    memset(c,0,sizeof(*c));c->pid=getpid();
    if(geteuid()!=0 || kernel_get_ucred_uid(c->pid)!=0){puts("PPR_CONTEXT_BLOCKED non-root agent");return 0;}
    c->authid=kernel_get_ucred_authid(c->pid);
    if(!c->authid || kernel_get_ucred_caps(c->pid,c->caps)!=0){puts("PPR_CONTEXT_BLOCKED credential read");return 0;}
    c->captured=true;
    uint8_t wanted[16];memcpy(wanted,c->caps,sizeof(wanted));wanted[7]|=0x40;
    bool ok=true;
    if(c->authid!=PPR_AUTHID && kernel_set_ucred_authid(c->pid,PPR_AUTHID)!=0){puts("PPR_CONTEXT_BLOCKED auth context");ok=false;}
    if(ok && memcmp(wanted,c->caps,sizeof(wanted)) && kernel_set_ucred_caps(c->pid,wanted)!=0){puts("PPR_CONTEXT_BLOCKED capability context");ok=false;}
    if(ok && ppr_cred_matches(c,PPR_AUTHID,wanted)){puts("PPR_CONTEXT_VERIFIED");return 1;}
    puts("PPR_CONTEXT_BLOCKED context verification");
    return ppr_cred_leave(c)?0:-1;
}
#endif
