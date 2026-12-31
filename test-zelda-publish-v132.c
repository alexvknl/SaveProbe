/* Host model for the same-filesystem publication helpers. Does not emulate PS5
 * access controls, or claim to prove compatibility with the actual console. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
static bool ready_ok=true, log_ok=true;
static bool ready(double d){(void)d;return ready_ok;}
static bool log_sync(void){return log_ok;}
static bool make_path(char p[512],const char *r,const char *n){int x=snprintf(p,512,"%s/%s",r,n);return x>0&&x<512;}
#include "zelda-publish-v132.h"
static void create(const char *p,const char *value){
 int fd=open(p,O_WRONLY|O_CREAT|O_EXCL,0600);assert(fd>=0);
 assert(write(fd,value,strlen(value))==(ssize_t)strlen(value));assert(!fsync(fd));assert(!close(fd));
}
static void check(const char *p,const char *value){
 char b[20]={0};int fd=open(p,O_RDONLY);assert(fd>=0);
 assert(read(fd,b,sizeof(b)-1)==(ssize_t)strlen(value));assert(!close(fd));assert(!strcmp(b,value));
}
int main(void){
 char dir[]="/tmp/sp132-zpub-XXXXXX";assert(mkdtemp(dir));
 char target[512],tmp[512],other[512];
 assert(make_path(target,dir,"progress.sav"));
 assert(zpub_path(tmp,dir,"0123456789abcdef0123456789abcdef",0));
 assert(!strstr(tmp,".sav"));
 create(target,"before");create(tmp,"after");
 ready_ok=false;assert(!zpub_rename(tmp,target,"progress.sav",0));check(target,"before");
 ready_ok=true;log_ok=false;assert(!zpub_rename(tmp,target,"progress.sav",0));check(target,"before");
 log_ok=true;assert(zpub_rename(tmp,target,"progress.sav",0));check(target,"after");
 assert(access(tmp,F_OK)<0&&errno==ENOENT);
 assert(make_path(other,dir,"caption.sav"));create(tmp,"new");
 assert(!link(tmp,other));assert(!unlink(tmp));check(other,"new");
 create(tmp,"reject");assert(link(tmp,other)<0&&errno==EEXIST);check(other,"new");
 assert(!unlink(tmp));assert(!unlink(target));assert(!unlink(other));assert(!rmdir(dir));
 puts("PASS: same-parent publish, readiness and log guards, and no-clobber new files");
}
