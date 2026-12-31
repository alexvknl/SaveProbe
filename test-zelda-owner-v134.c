/* Host simulation: POSIX context switching and real scratch-file operations,
 * but not PS5-specific access controls. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
static uid_t real_uid=1,effective=0,saved_uid=0;
static gid_t real_gid=1,effective_gid=1,new_gid=0;
static int fail_uid_read,inconsistent_uid,fail_context_read,change_context,switches;
static uint64_t fake_auth=UINT64_C(0x4800000000010003);
static uint8_t fake_caps[16]={1,2,3};
static int zowner_getresuid(uid_t *r,uid_t *e,uid_t *s){
 if(fail_uid_read){errno=ENOSYS;return -1;}
 *r=real_uid;*e=inconsistent_uid?42:effective;*s=saved_uid;return 0;
}
static uint64_t kernel_get_ucred_authid(pid_t p){assert(p==getpid());return fake_auth;}
static int kernel_get_ucred_caps(pid_t p,uint8_t v[16]){assert(p==getpid());if(fail_context_read)return -1;memcpy(v,fake_caps,16);return 0;}
#define SP_ZOWNER_TEST
static int fail_switch,fail_restore,partial_switch;
static bool ready_ok=true;
static volatile sig_atomic_t stopped;
static uid_t fake_uid(void){return real_uid;}
static uid_t fake_euid(void){return effective;}
static gid_t fake_gid(void){return real_gid;}
static gid_t fake_egid(void){return effective_gid;}
static int fake_seteuid(uid_t uid){
 switches++;
 if(uid!=effective&&effective!=0&&uid!=saved_uid&&uid!=real_uid){errno=EPERM;return -1;}
 if(uid==0&&fail_restore){errno=EPERM;return -1;}
 if(uid==1&&fail_switch){if(partial_switch)effective=1;errno=EPERM;return -1;}
 effective=uid;if(uid==0&&change_context)fake_caps[0]^=1;return 0;
}
static int fake_stat(const char *p,struct stat *s){int rc=lstat(p,s);if(!rc){s->st_uid=1;s->st_gid=0;}return rc;}
static int fake_fstat(int fd,struct stat *s){int rc=fstat(fd,s);if(!rc){s->st_uid=1;s->st_gid=new_gid;}return rc;}
#define getuid fake_uid
#define geteuid fake_euid
#define getgid fake_gid
#define getegid fake_egid
#define seteuid fake_seteuid
#define lstat fake_stat
#define fstat fake_fstat
static bool regular_safe(const struct stat *s){return S_ISREG(s->st_mode)&&s->st_nlink==1;}
static bool directory_safe(const struct stat *s){return S_ISDIR(s->st_mode);}
static bool make_path(char p[512],const char *r,const char *n){int x=snprintf(p,512,"%s/%s",r,n);return x>0&&x<512;}
static bool absent(const char *p){struct stat s;return lstat(p,&s)&&errno==ENOENT;}
static bool ready(double d){(void)d;return ready_ok;}
static bool validtime(double d){(void)d;return !stopped;}
static bool log_sync(void){return !fflush(stdout);}
static bool write_all(int fd,const void *p,size_t n){return write(fd,p,n)==(ssize_t)n;}
static bool dir_sync(const char *p){int fd=open(p,O_RDONLY|O_DIRECTORY);if(fd<0)return false;bool ok=!fsync(fd);return !close(fd)&&ok;}
static bool same_stat(const struct stat *a,const struct stat *b){return a->st_ino==b->st_ino&&a->st_dev==b->st_dev&&a->st_size==b->st_size;}
#include "saveprobe-v03-sha256.h"
static bool digest_path(const char *p,uint64_t size,const char *expected,char out[65],int unused,struct stat *s,double d){
 (void)out;(void)unused;(void)d;unsigned char b[128],raw[32];char hex[65];struct sha256 h;
 int fd=open(p,O_RDONLY);if(fd<0)return false;ssize_t got=read(fd,b,sizeof(b));if(s)assert(!fstat(fd,s));close(fd);
 if(got<0||(uint64_t)got!=size)return false;
 sha_init(&h);sha_update(&h,b,(size_t)got);sha_final(&h,raw);sha_hex(raw,hex);return !strcmp(hex,expected);
}
#include "zelda-owner-v134.h"
int main(void){
 char dir[]="/tmp/sp134-XXXXXX";assert(mkdtemp(dir));
 char a[512],b[512],live[512],src[512],tmp[512];
 #define PATH(p,n) assert(snprintf(p,sizeof(p),"%s/%s",dir,n)>0)
 PATH(a,"a.probe");PATH(b,"b.probe");PATH(live,"progress.sav");PATH(src,"source");PATH(tmp,"candidate.tmp");
 struct stat pp;assert(!lstat(dir,&pp));struct zowner x;bool clean=true;
 // Exact observed ruid=1/euid=0/egid=1, with saved root.
 assert(real_uid==1&&effective_gid==1&&saved_uid==0);
 assert(zowner_enter(&pp,&x)&&effective==1);zowner_leave(&x);assert(effective==0&&effective_gid==1);
 // No recoverable root: do not call setter at all.
 int prior=switches;saved_uid=1;
 assert(!zowner_enter(&pp,&x)&&effective==0&&switches==prior);
 assert(!zowner_probe(dir,&pp,a,b,false,&clean,1)&&clean&&absent(a)&&absent(b)&&switches==prior);
 // Read-only syscall failure or inconsistent result: no context switch.
 saved_uid=0;fail_uid_read=1;
 assert(!zowner_enter(&pp,&x)&&switches==prior);fail_uid_read=0;inconsistent_uid=1;
 assert(!zowner_enter(&pp,&x)&&switches==prior);inconsistent_uid=0;
 fail_context_read=1;assert(!zowner_enter(&pp,&x)&&switches==prior);fail_context_read=0;
 // Prior real-root context still works even if saved UID is 1.
 real_uid=0;saved_uid=1;effective_gid=0;
 assert(zowner_enter(&pp,&x)&&effective==1);zowner_leave(&x);assert(effective==0);
 real_uid=1;effective_gid=1;saved_uid=0;
 fail_switch=1;assert(!zowner_enter(&pp,&x)&&effective==0);
 partial_switch=1;assert(!zowner_enter(&pp,&x)&&effective==0);fail_switch=partial_switch=0;
 struct stat wrong=pp;wrong.st_uid=2;assert(!zowner_enter(&wrong,&x)&&effective==0);
 wrong=pp;wrong.st_gid=1;assert(!zowner_enter(&wrong,&x)&&effective==0);
 assert(zowner_probe(dir,&pp,a,b,false,&clean,1)&&clean&&absent(a)&&absent(b)&&effective==0);
 assert(zowner_probe(dir,&pp,a,b,true,&clean,1)&&clean&&absent(a)&&absent(b)&&effective==0);
 // A filesystem which creates group-1 files must stop safely and clean the exact inode.
 new_gid=1;
 assert(!zowner_probe(dir,&pp,a,b,false,&clean,1)&&clean&&absent(a)&&absent(b)&&effective==0);
 new_gid=0;
 ready_ok=false;assert(!zowner_probe(dir,&pp,a,b,false,&clean,1)&&clean&&absent(a));ready_ok=true;
 int fd=open(a,O_CREAT|O_EXCL|O_WRONLY,0600);assert(fd>=0&&!close(fd));
 assert(!zowner_probe(dir,&pp,a,b,false,&clean,1)&&!clean&&!absent(a));assert(!unlink(a));
 fd=open(src,O_CREAT|O_EXCL|O_WRONLY,0600);assert(fd>=0&&write_all(fd,"abc",3)&&!close(fd));
 fd=open(live,O_CREAT|O_EXCL|O_WRONLY,0600);assert(fd>=0&&write_all(fd,"old",3)&&!close(fd));
 struct stat perm,result;assert(!lstat(live,&perm));bool created=false;
 const char *sha="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
 assert(zowner_copy(src,tmp,dir,&pp,3,sha,&perm,&result,&created,1)&&created&&effective==0);
 char c[4]={0};fd=open(live,O_RDONLY);assert(fd>=0&&read(fd,c,3)==3&&!close(fd)&&!strcmp(c,"old"));
 assert(zowner_op(ZRENAME,dir,&pp,tmp,live,0,1)&&absent(tmp)&&effective==0);
 assert(digest_path(live,3,sha,NULL,-1,NULL,1));
 // The staged candidate may be created with the wrong group; no publication is allowed.
 new_gid=1;created=false;
 assert(!zowner_copy(src,tmp,dir,&pp,3,sha,&perm,&result,&created,1)&&created&&zowner_inode(tmp,&result));
 assert(zowner_op(ZUNLINK,dir,&pp,tmp,NULL,0,1)&&absent(tmp));
 new_gid=0;
 // The destination still contains the original data when copying fails.
 created=false;assert(!zowner_copy(src,tmp,dir,&pp,3,"wrong",&perm,&result,&created,1)&&!created&&absent(tmp));
 assert(!unlink(src)&&!unlink(live)&&!rmdir(dir));
 // Unverifiable restoration must terminate without continuing in owner context.
 fflush(stdout);pid_t child=fork();assert(child>=0);
 if(!child){assert(zowner_enter(&pp,&x));fail_restore=1;zowner_leave(&x);_exit(99);}
 int status;assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==1);
 // Even if effective UID restores, an unexpected security context change is fatal.
 fflush(stdout);child=fork();assert(child>=0);
 if(!child){assert(zowner_enter(&pp,&x));change_context=1;zowner_leave(&x);_exit(99);}
 assert(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==1);
 puts("PASS: observed UID/GID context, saved-root guard, read failures, roundtrip, metadata mismatch cleanup, fail-closed restoration and guarded publish");
}
