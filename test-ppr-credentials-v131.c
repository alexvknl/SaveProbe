/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <assert.h>
#include <unistd.h>
#include <sys/types.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define SP_PPR_CREDENTIAL_TEST
static const uint64_t original=UINT64_C(0x4800000000010003);
static uint64_t fake_auth;
static uint8_t fake_caps[16],saved_caps[16];
static int fail_auth,fail_caps,fail_restore,fail_read,sets;
static uid_t fake_uid;
static uid_t fake_geteuid(void){return fake_uid;}
#define geteuid fake_geteuid
static uid_t kernel_get_ucred_uid(pid_t p){assert(p==getpid());return fake_uid;}
static uint64_t kernel_get_ucred_authid(pid_t p){assert(p==getpid());return fake_auth;}
static int kernel_get_ucred_caps(pid_t p,uint8_t v[16]){assert(p==getpid());if(fail_read)return -1;memcpy(v,fake_caps,16);return 0;}
static int kernel_set_ucred_authid(pid_t p,uint64_t v){assert(p==getpid());sets++;if(fail_restore&&v==original)return -1;fake_auth=v;if(fail_auth){fail_auth=0;return -1;}return 0;}
static int kernel_set_ucred_caps(pid_t p,const uint8_t v[16]){assert(p==getpid());sets++;if(fail_restore&&!memcmp(v,saved_caps,16))return -1;memcpy(fake_caps,v,16);if(fail_caps){fail_caps=0;return -1;}return 0;}
#include "ppr-credentials-v131.h"
static void reset(void){fake_auth=original;memset(saved_caps,0x21,16);memcpy(fake_caps,saved_caps,16);fake_uid=0;fail_auth=fail_caps=fail_restore=fail_read=sets=0;}
static void restored(void){assert(fake_auth==original&&!memcmp(fake_caps,saved_caps,16));}
int main(void){
 struct ppr_credentials c;
 reset();assert(ppr_cred_enter(&c)==1);assert(fake_auth==PPR_AUTHID&&fake_caps[7]==(0x21|0x40));assert(ppr_cred_leave(&c));restored();assert(sets==4);
 reset();fake_uid=1;assert(ppr_cred_enter(&c)==0&&sets==0);restored();
 reset();fail_read=1;assert(ppr_cred_enter(&c)==0&&sets==0);restored();
 reset();fail_auth=1;assert(ppr_cred_enter(&c)==0);restored();assert(sets==2);
 reset();fail_caps=1;assert(ppr_cred_enter(&c)==0);restored();assert(sets==4);
 reset();fail_caps=1;fail_restore=1;assert(ppr_cred_enter(&c)==-1);
 reset();assert(ppr_cred_enter(&c)==1);fail_restore=1;assert(!ppr_cred_leave(&c));
 reset();fake_auth=PPR_AUTHID;fake_caps[7]|=0x40;assert(ppr_cred_enter(&c)==1&&sets==0);assert(ppr_cred_leave(&c)&&sets==0);
 puts("PASS: 8 simulated credential-context scenarios; success, partial failure, read failure, non-root and closing failure");
 return 0;
}
