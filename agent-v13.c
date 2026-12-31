/* SPDX-License-Identifier: GPL-3.0-or-later
 * SaveProbe 1.3 — opt-in save sync; backup-first on target. LNC declarations from supplied
 * Garlic savemgr; process layouts and notification ABI from supplied
 * ps5-payload-sdk examples (Copyright 2023 John Tornblom, GPL-3.0-or-later).
 */
#define _BSD_SOURCE 1
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/proc.h>
#include <sys/user.h>
#include <sys/sysctl.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <stddef.h>
#include "saveprobe-v03-state.h"
#include "saveprobe-v03-sha256.h"
#include "sfo-v05.h"
struct source_entry {const char *name;uint64_t size;const char *sha;};
#include "sqlite3.h"
#include <sys/file.h>
#include <inttypes.h>
#include "config-v10.h"

extern int sceSystemServiceGetAppIdOfRunningBigApp(void);
extern void sceLncUtilGetAppTitleId(unsigned int,char *);
extern int sceUserServiceInitialize(void *);
extern int sceUserServiceGetForegroundUser(int *);
struct app_info { uint32_t app_id; uint64_t unknown1; uint32_t app_type; char title_id[10]; char unknown2[0x3c]; };
extern int sceKernelGetAppInfo(pid_t,struct app_info *);
_Static_assert(offsetof(struct app_info,title_id)==20,"SDK sample layout");
typedef struct notify_request { char reserved[45]; char message[3075]; } notify_request_t;
extern int sceKernelSendNotificationRequest(int,notify_request_t *,size_t,int);

#ifndef PROBE_BASELINE_TITLE
#define PROBE_BASELINE_TITLE ""
#endif
#define RUN_SECONDS 600
#define INTERVAL 3
#define SETTLE_SECONDS 15
#define MAX_PROCS 1024
#define MAX_PROC_BYTES (4u*1024u*1024u)
#define MAX_ENTRIES 512
#define MAX_BYTES (512ull*1024*1024)
#define READ_CHUNK (256u*1024u)
#define READ_SECONDS 30
static const char log_path[]="/data/ps5-saveprobe-public.log";
static volatile sig_atomic_t stopped;
static void stop(int sig){(void)sig;stopped=1;}
static double mono(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;return (double)t.tv_sec+(double)t.tv_nsec/1e9;}
static void notify(const char *msg){notify_request_t req={0};snprintf(req.message,sizeof(req.message),"SaveProbe: %s",msg);int rc=sceKernelSendNotificationRequest(0,&req,sizeof(req),0);printf("NOTIFY rc=%d %s\n",rc,msg);}
static int foreground(void){int uid=0;return sceUserServiceGetForegroundUser(&uid)==0 && uid>0?uid:0;}
static enum lnc_result get_lnc(int *app,char title[32]){memset(title,0,32);*app=sceSystemServiceGetAppIdOfRunningBigApp();if(*app>0){sceLncUtilGetAppTitleId((unsigned)*app,title);title[31]=0;}return classify_lnc(*app,title);}

struct proc_result { bool complete; unsigned scanned,ok,errors,matching,game_titles; };
static struct proc_result query_processes(int watched_app,const char *watched_title){
    struct proc_result r={0};int mib[4]={CTL_KERN,KERN_PROC,KERN_PROC_PROC,0};size_t n=0;
    if(sysctl(mib,4,NULL,&n,NULL,0)!=0 || !n || n>MAX_PROC_BYTES)return r;
    if(n<=MAX_PROC_BYTES-65536)n+=65536;
    void *buf=malloc(n);if(!buf)return r;size_t cap=n;
    if(sysctl(mib,4,buf,&n,NULL,0)!=0 || !n || n>cap){free(buf);return r;}
    r.complete=true;size_t off=0;
    while(off<n){
        int sz=0;if(n-off<sizeof(sz) || ++r.scanned>MAX_PROCS){r.complete=false;break;}
        memcpy(&sz,(char*)buf+off,sizeof(sz));
        if(sz<=0 || (size_t)sz>n-off || (size_t)sz<offsetof(struct kinfo_proc,ki_pid)+sizeof(pid_t)){r.complete=false;break;}
        pid_t pid=0;memcpy(&pid,(char*)buf+off+offsetof(struct kinfo_proc,ki_pid),sizeof(pid));off+=(size_t)sz;
        if(pid<=0)continue;
        union {struct app_info info;unsigned char raw[256];} data={0};
        if(sceKernelGetAppInfo(pid,&data.info)){r.errors++;continue;}r.ok++;
        bool match=watched_app>0 && data.info.app_id==(uint32_t)watched_app;
        bool has_title=false;
        /* SDK samples use title offsets 20 and 16. Test both; record only valid, terminated title IDs. */
        static const unsigned offsets[]={20,16};
        for(unsigned j=0;j<2;j++){
            unsigned x=offsets[j];char title[10];if(data.raw[x+9])continue;
            memcpy(title,data.raw+x,9);title[9]=0;
            if(!valid_title(title))continue;
            has_title=true;if(watched_title && !strcmp(watched_title,title))match=true;
        }
        if(has_title)r.game_titles++;
        if(match)r.matching++;
    }
    free(buf);return r;
}
static bool proc_ok(struct proc_result p){return p.complete && p.ok>0 && p.errors==0;}
static bool quiet_check(int uid,int prev_app,const char *title,bool processes,double deadline){
    double n=mono();if(stopped || n<0 || n>=deadline || !uid || foreground()!=uid)return false;
    int app;char tid[32];if(get_lnc(&app,tid)!=LNC_EMPTY_CANDIDATE)return false;
    if(processes){struct proc_result p=query_processes(prev_app,title);if(!proc_ok(p)||p.matching||p.game_titles)return false;}
    return true;
}

struct entry {char name[256];struct stat st;unsigned char digest[32];char meta[8300],row[128];};
struct snapshot {char title[10];int uid;size_t count;uint64_t bytes;bool missing,inventory_proof;struct entry entries[MAX_ENTRIES];};
static bool same_time(struct timespec a,struct timespec b){return a.tv_sec==b.tv_sec&&a.tv_nsec==b.tv_nsec;}
static bool same_stat(const struct stat *a,const struct stat *b){return S_ISREG(a->st_mode)&&S_ISREG(b->st_mode)&&a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_size==b->st_size&&a->st_mode==b->st_mode&&a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&a->st_flags==b->st_flags&&same_time(a->st_mtim,b->st_mtim)&&same_time(a->st_ctim,b->st_ctim);}
static int entry_cmp(const void *a,const void *b){return strcmp(((const struct entry*)a)->name,((const struct entry*)b)->name);}
static bool root_path(char path[256],int uid,const char *title){if(uid<=0||!valid_title(title)||strncmp(title,"PPSA",4)||!strcmp(title,"PPSA93339"))return false;int n=snprintf(path,256,"/user/home/%08x/savedata_prospero/%s",(unsigned)uid,title);return n>0&&n<256;}
static bool make_path(char path[512],const char *root,const char *name){int n=snprintf(path,512,"%s/%s",root,name);return n>0&&n<512;}
static bool zsegment(const char *s){if(!*s||strlen(s)>100||!strcmp(s,".")||!strcmp(s,".."))return false;for(;*s;s++)if(!((*s>='a'&&*s<='z')||(*s>='A'&&*s<='Z')||(*s>='0'&&*s<='9')||*s=='_'||*s=='-'||*s=='.'))return false;return true;}
static bool zcollect(struct snapshot *s,const char *root,const char *rel,unsigned depth){
 if(depth>6)return false;
 char path[512];if(!make_path(path,root,rel))return false;
 DIR *d=opendir(path);if(!d)return false;bool ok=true;unsigned seen=0;
 for(;;){errno=0;struct dirent *f=readdir(d);if(!f){if(errno)ok=false;break;}if(!strcmp(f->d_name,".")||!strcmp(f->d_name,".."))continue;
 if(++seen>4096||!zsegment(f->d_name)){ok=false;break;}
 char sub[256],full[512];int n=snprintf(sub,sizeof(sub),"%s%s%s",rel,*rel?"/":"",f->d_name);
 struct stat st;if(n<0||(size_t)n>=sizeof(sub)||!make_path(full,root,sub)||lstat(full,&st)){ok=false;break;}
 if(S_ISDIR(st.st_mode)){if(!zcollect(s,root,sub,depth+1)){ok=false;break;}}
 else if(S_ISREG(st.st_mode)){size_t len=strlen(sub);if(len<4||strcmp(sub+len-4,".sav"))continue;
 if(st.st_size<0||s->count>=MAX_ENTRIES||(uint64_t)st.st_size>MAX_BYTES-s->bytes){ok=false;break;}
 struct entry *e=&s->entries[s->count++];strcpy(e->name,sub);e->st=st;s->bytes+=(uint64_t)st.st_size;}
 else{ok=false;break;}
 }closedir(d);return ok;
}
static bool collect(struct snapshot *s,int uid,const char *title){
    char root[256];if(!root_path(root,uid,title))return false;
    s->count=0;s->bytes=0;s->missing=false;s->uid=uid;memcpy(s->title,title,10);
    struct stat rt;if(lstat(root,&rt)){if(errno==ENOENT){s->missing=true;return true;}printf("LIST_ROOT_ERROR errno=%d\n",errno);return false;}
    if(!S_ISDIR(rt.st_mode)){puts("LIST_ROOT_NOT_DIRECTORY");return false;}
    if(!strcmp(title,"PPSA93339")){bool z=zcollect(s,root,"",0);qsort(s->entries,s->count,sizeof(s->entries[0]),entry_cmp);return z;}
    DIR *d=opendir(root);if(!d){printf("LIST_OPEN_ERROR errno=%d\n",errno);return false;}bool ok=true;unsigned seen=0;
    for(;;){
        errno=0;struct dirent *f=readdir(d);if(!f){if(errno)ok=false;break;}
        if(++seen>4096){ok=false;break;}
        if(strncmp(f->d_name,"sdimg_",6))continue;
        size_t len=strlen(f->d_name);char path[512];struct stat st;
        if(len>=sizeof(s->entries[0].name)||strchr(f->d_name,'/')||!make_path(path,root,f->d_name)||lstat(path,&st)||!S_ISREG(st.st_mode)||st.st_size<0){printf("UNSAFE_OR_UNREADABLE_ENTRY %s\n",f->d_name);ok=false;break;}
        if(s->count>=MAX_ENTRIES||(uint64_t)st.st_size>MAX_BYTES-s->bytes){puts("SNAPSHOT_LIMIT_HIT");ok=false;break;}
        struct entry *e=&s->entries[s->count++];memcpy(e->name,f->d_name,len+1);e->st=st;s->bytes+=(uint64_t)st.st_size;
    }
    closedir(d);if(!ok)return false;qsort(s->entries,s->count,sizeof(s->entries[0]),entry_cmp);return true;
}
static bool same_metadata(const struct snapshot *a,const struct snapshot *b){if(a->count!=b->count||a->uid!=b->uid||strcmp(a->title,b->title)||a->missing!=b->missing)return false;for(size_t i=0;i<a->count;i++)if(strcmp(a->entries[i].name,b->entries[i].name)||!same_stat(&a->entries[i].st,&b->entries[i].st))return false;return true;}
static bool hash_entry(struct entry *e,const char *root,int uid,int watched_app,const char *title,double deadline,unsigned char *buf){
    char path[512];if(!make_path(path,root,e->name)||!quiet_check(uid,watched_app,title,false,deadline))return false;
    int fd=open(path,O_RDONLY|O_NOFOLLOW);if(fd<0){printf("READ_OPEN_ERROR %s errno=%d\n",e->name,errno);return false;}
    struct stat before,after;bool ok=fstat(fd,&before)==0&&same_stat(&before,&e->st);struct sha256 s;sha_init(&s);uint64_t size=0,next_check=0;
    while(ok){
        if(size>=next_check){if(!quiet_check(uid,watched_app,title,false,deadline)){ok=false;break;}next_check=size+(4u*1024*1024);}
        ssize_t n=read(fd,buf,READ_CHUNK);if(n<0){if(errno==EINTR&&!stopped)continue;ok=false;break;}if(!n)break;
        if((uint64_t)n>(uint64_t)e->st.st_size-size){ok=false;break;}
        sha_update(&s,buf,(size_t)n);size+=(uint64_t)n;
    }
    if(fstat(fd,&after)||!same_stat(&e->st,&after)||size!=(uint64_t)e->st.st_size)ok=false;
    close(fd);if(ok)sha_final(&s,e->digest);else printf("READ_ABORTED %s bytes=%llu\n",e->name,(unsigned long long)size);return ok;
}
static struct snapshot *take_snapshot(int uid,const char *title,int watched_app,double run_deadline){
    double now=mono(),deadline=now+READ_SECONDS;if(run_deadline<deadline)deadline=run_deadline;
    if(now<0||!quiet_check(uid,watched_app,title,true,deadline)){puts("SNAPSHOT_SKIPPED not quiet");return NULL;}
    struct snapshot *s=calloc(1,sizeof(*s)),*after=calloc(1,sizeof(*after));unsigned char *buf=malloc(READ_CHUNK);char root[256];
    bool ok=s&&after&&buf&&root_path(root,uid,title)&&collect(s,uid,title);
    if(ok){printf("READ_BEGIN title=%s containers=%zu bytes=%llu\n",title,s->count,(unsigned long long)s->bytes);for(size_t i=0;i<s->count&&ok;i++)ok=hash_entry(&s->entries[i],root,uid,watched_app,title,deadline,buf);}
    if(ok)ok=collect(after,uid,title)&&same_metadata(s,after)&&quiet_check(uid,watched_app,title,true,deadline);
    free(after);free(buf);
    if(!ok){free(s);puts("SNAPSHOT_ABORTED");return NULL;}
    for(size_t i=0;i<s->count;i++){char hex[65];sha_hex(s->entries[i].digest,hex);printf("RAW_SHA256 %s/%s bytes=%llu backup=%d hash=%s\n",title,s->entries[i].name,(unsigned long long)s->entries[i].st.st_size,!strncmp(s->entries[i].name,"sdimg_sce_bu_",13),hex);}
    printf("SNAPSHOT_OK title=%s containers=%zu bytes=%llu seconds=%.2f\n",title,s->count,(unsigned long long)s->bytes,mono()-now);return s;
}
/* Backup transport: one short-lived TCP connection per HTTP request.
 * No receive-to-save path, no PS5 file writes beyond the private diagnostic log. */
#define UPLOAD_SECONDS 60
#define NAS_IP PROBE_NAS_IP
#define NAS_PORT 8795
#ifndef PROBE_TOKEN
#define PROBE_TOKEN ""
#endif
#ifndef PROBE_CONSOLE
#define PROBE_CONSOLE "unconfigured"
#endif
#ifndef PROBE_EXPECTED_UID
#define PROBE_EXPECTED_UID 0
#endif
static bool safe_name(const char *s){if(strncmp(s,"sdimg_",6)||!s[6]||strlen(s)>255)return false;for(const unsigned char *p=(const unsigned char*)s;*p;p++)if(!((*p>='a'&&*p<='z')||(*p>='A'&&*p<='Z')||(*p>='0'&&*p<='9')||*p=='_'||*p=='-'||*p=='.'))return false;return true;}
static bool send_all(int fd,const void *data,size_t len,double deadline){const unsigned char *p=data;while(len){double n=mono();if(stopped||n<0||n>=deadline)return false;ssize_t w=send(fd,p,len,0);if(w<0&&errno==EINTR)continue;if(w<=0)return false;p+=w;len-=(size_t)w;}return true;}
static int connect_nas(double deadline){
    double n=mono();if(n<0||n>=deadline||stopped)return -1;
    int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)return -1;
    int flags=fcntl(fd,F_GETFL,0);if(flags<0||fcntl(fd,F_SETFL,flags|O_NONBLOCK)){close(fd);return -1;}
    struct sockaddr_in addr={0};addr.sin_len=sizeof(addr);addr.sin_family=AF_INET;addr.sin_port=htons(NAS_PORT);
    if(inet_pton(AF_INET,NAS_IP,&addr.sin_addr)!=1){close(fd);return -1;}
    if(connect(fd,(struct sockaddr*)&addr,sizeof(addr))<0){
        if(errno!=EINPROGRESS){close(fd);return -1;}
        struct pollfd p={.fd=fd,.events=POLLOUT};int timeout=(int)((deadline-n)*1000);if(timeout>3000)timeout=3000;if(timeout<1)timeout=1;
        if(poll(&p,1,timeout)<=0){close(fd);return -1;}
        int err=0;socklen_t sz=sizeof(err);if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&sz)||err){close(fd);return -1;}
    }
    struct timeval tv={.tv_sec=15,.tv_usec=0};
    if(fcntl(fd,F_SETFL,flags)||setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv))||setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv))){close(fd);return -1;}
    return fd;
}
static int http_begin(const char *method,const char *path,uint64_t size,double deadline){
    if(strlen(PROBE_TOKEN)!=64){puts("NAS_TOKEN_NOT_CONFIGURED");return -1;}
    int fd=connect_nas(deadline);if(fd<0){printf("NAS_CONNECT_FAILED errno=%d\n",errno);return -1;}
    char h[1024];int n=snprintf(h,sizeof(h),"%s %s HTTP/1.1\r\nHost: " NAS_IP ":8795\r\nAuthorization: Bearer %s\r\nX-SaveProbe-Version: 1.3\r\nContent-Type: application/octet-stream\r\nContent-Length: %llu\r\nConnection: close\r\n\r\n",method,path,PROBE_TOKEN,(unsigned long long)size);
    if(n<=0||(size_t)n>=sizeof(h)||!send_all(fd,h,(size_t)n,deadline)){close(fd);return -1;}return fd;
}
static int http_status(int fd,double deadline){
    char line[256];size_t pos=0;int status=-1;
    while(pos<sizeof(line)-1){double n=mono();if(stopped||n<0||n>=deadline)break;char c;ssize_t r=recv(fd,&c,1,0);if(r<0&&errno==EINTR)continue;if(r!=1)break;line[pos++]=c;if(c=='\n'){line[pos]=0;if(sscanf(line,"HTTP/1.%*1[01] %d",&status)!=1)status=-1;break;}}
    close(fd);return status;
}
static int head_blob(const char *path,double deadline){int fd=http_begin("HEAD",path,0,deadline);return fd<0?-1:http_status(fd,deadline);}
static bool put_blob(const struct entry *e,const char *root,const struct snapshot *s,int watched_app,const char *path,double deadline,unsigned char *buf){
    char full[512];if(!make_path(full,root,e->name)||!quiet_check(s->uid,watched_app,s->title,true,deadline))return false;
    int file=open(full,O_RDONLY|O_NOFOLLOW);if(file<0)return false;
    struct stat st;bool ok=fstat(file,&st)==0&&same_stat(&st,&e->st);int fd=ok?http_begin("PUT",path,(uint64_t)e->st.st_size,deadline):-1;if(fd<0){close(file);return false;}
    struct sha256 hash;sha_init(&hash);uint64_t size=0,next_check=0;
    while(ok){
        if(size>=next_check){if(!quiet_check(s->uid,watched_app,s->title,false,deadline)){ok=false;break;}next_check=size+(4u*1024*1024);}
        ssize_t n=read(file,buf,READ_CHUNK);if(n<0&&errno==EINTR&&!stopped)continue;if(n<0){ok=false;break;}if(!n)break;
        if((uint64_t)n>(uint64_t)e->st.st_size-size){ok=false;break;}sha_update(&hash,buf,(size_t)n);
        if(!send_all(fd,buf,(size_t)n,deadline)){ok=false;break;}size+=(uint64_t)n;
    }
    unsigned char digest[32];sha_final(&hash,digest);
    if(size!=(uint64_t)e->st.st_size||memcmp(digest,e->digest,32)||fstat(file,&st)||!same_stat(&st,&e->st))ok=false;
    close(file);
    if(!ok){close(fd);printf("NAS_UPLOAD_INTERRUPTED %s\n",e->name);return false;}
    int status=http_status(fd,deadline);printf("NAS_BLOB_HTTP %s status=%d\n",e->name,status);return status==200||status==201;
}
#define BLOB_BYTES 0x8000u
#define BLOB_HEADER 20u
struct task {
    char live[512],source[512],original[512],candidate[512],temp[512],rollback[512];
    char origsha[65],newsha[65];
    struct stat temp_stat,rollback_stat;
    bool local,needs,renamed,temp_valid,rollback_valid;
};
static char active_title[10];
static uint32_t source_uid;static uint64_t source_aid;
#define TARGET_UID PROBE_EXPECTED_UID
#define TARGET_AID PROBE_EXPECTED_AID
#define SOURCE_UID source_uid
#define SOURCE_AID source_aid
#define EXPECTED_TITLE active_title
static bool ready(double deadline){return quiet_check((int)TARGET_UID,0,EXPECTED_TITLE,true,deadline);}
static bool validtime(double deadline){double n=mono();return !stopped&&n>=0&&n<deadline;}
static bool write_all(int fd,const void *data,size_t len){
    const unsigned char *p=data;
    while(len){ssize_t n=write(fd,p,len);if(n<0&&errno==EINTR&&!stopped)continue;if(n<=0)return false;p+=n;len-=(size_t)n;}
    return true;
}
static bool log_sync(void){return fflush(stdout)==0&&fsync(STDOUT_FILENO)==0;}
static bool digest_path(const char *p,uint64_t size,const char *expected,char result[65],
                        int out,struct stat *st,double deadline){
    int fd=open(p,O_RDONLY|O_NOFOLLOW);
    if(fd<0){printf("OPEN_FAILED %s errno=%d\n",p,errno);return false;}
    struct stat a,b,c;bool ok=fstat(fd,&a)==0&&S_ISREG(a.st_mode)&&a.st_nlink==1&&a.st_size>=0&&(uint64_t)a.st_size==size;
    unsigned char *buf=malloc(READ_CHUNK);if(!buf)ok=false;
    struct sha256 h;sha_init(&h);uint64_t pos=0,next_check=0;
    while(ok&&pos<size){
        if(!validtime(deadline)){ok=false;break;}
        if(pos>=next_check){if(!quiet_check((int)TARGET_UID,0,EXPECTED_TITLE,false,deadline)){ok=false;break;}next_check=pos+4*1024*1024;}
        size_t want=size-pos<READ_CHUNK?(size_t)(size-pos):READ_CHUNK;
        ssize_t got=pread(fd,buf,want,(off_t)pos);if(got<0&&errno==EINTR&&!stopped)continue;
        if(got<=0){ok=false;break;}
        sha_update(&h,buf,(size_t)got);
        if(out>=0&&!write_all(out,buf,(size_t)got)){ok=false;break;}
        pos+=(size_t)got;
    }
    unsigned char hash[32];char hex[65];sha_final(&h,hash);sha_hex(hash,hex);
    if(!ok||pos!=size||(expected&&strcmp(expected,hex))||fstat(fd,&b)||!same_stat(&a,&b)||lstat(p,&c)||!same_stat(&a,&c))ok=false;
    if(close(fd))ok=false;
    if(ok&&st)*st=b;
    if(ok&&result)memcpy(result,hex,65);
    if(!ok)printf("DIGEST_REJECTED %s bytes=%llu actual=%s\n",p,(unsigned long long)pos,hex);
    free(buf);return ok;
}
static bool copynew(const char *src,const char *dst,uint64_t size,const char *sha,
                    const struct stat *permissions,struct stat *result,double deadline){
    int fd=open(dst,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
    if(fd<0){printf("COPY_OPEN_FAILED %s errno=%d\n",dst,errno);return false;}
    bool ok=digest_path(src,size,sha,NULL,fd,NULL,deadline);
    if(ok&&permissions){
        struct stat st;
        if(fstat(fd,&st))ok=false;
        if(ok&&(st.st_uid!=permissions->st_uid||st.st_gid!=permissions->st_gid)&&fchown(fd,permissions->st_uid,permissions->st_gid))ok=false;
        if(ok&&fchmod(fd,permissions->st_mode&0777))ok=false;
        if(ok&&(fstat(fd,&st)||st.st_uid!=permissions->st_uid||st.st_gid!=permissions->st_gid||
                (st.st_mode&0777)!=(permissions->st_mode&0777)||st.st_flags!=permissions->st_flags))ok=false;
    }else if(ok&&fchmod(fd,0644))ok=false;
    if(ok&&fsync(fd))ok=false;
    if(close(fd))ok=false;
    if(ok)ok=digest_path(dst,size,sha,NULL,-1,result,deadline);
    if(!ok)printf("COPY_NOT_VERIFIED %s errno=%d\n",dst,errno);
    return ok;
}
static bool geometry(const char *path,uint64_t size){
    unsigned char h[0x36c];int fd=open(path,O_RDONLY|O_NOFOLLOW);if(fd<0)return false;
    bool ok=pread(fd,h,sizeof(h),0)==(ssize_t)sizeof(h);close(fd);
    if(!ok)return false;
    uint64_t blocks=le64(h+0x38);uint32_t ext=le32(h+0x368);
    return le64(h)==2&&le64(h+8)==20130315&&le32(h+0x20)==65536&&ext>0&&ext<blocks&&
        size%65536==0&&blocks==size/65536;
}
struct native_arg{const char *path;void *buf;uint32_t size,pad;uint64_t *out;};
static const unsigned read_cmds[]={0xC0189111u,0xC0209116u};
static const unsigned write_cmds[]={0x80189112u,0x80209118u};
static int metadata_read(int fd,const char *path,unsigned char sfo[BLOB_BYTES],int *variant){
    unsigned char *blob=calloc(1,BLOB_BYTES);if(!blob)return -1;int result=-1;
    for(int i=0;i<2;i++){
        uint64_t out=0;struct native_arg a={.path=path,.buf=blob,.size=BLOB_BYTES,.out=&out};memset(blob,0,BLOB_BYTES);
        errno=0;int r=ioctl(fd,read_cmds[i],&a);int error=errno;
        if(r<0||memcmp(blob,"PS5PARAM",8)){printf("PARAM_READ_UNAVAILABLE variant=%d rc=%d errno=%d\n",i,r,r<0?error:0);continue;}
        uint32_t ver=le32(blob+8),size=le32(blob+12),off=le32(blob+16);
        if(ver||!size||size>BLOB_BYTES-BLOB_HEADER||off<BLOB_HEADER||(uint64_t)off+size>BLOB_BYTES)break;
        struct owner o;if(!owner_fields(blob+off,size,&o))break;
        memcpy(sfo,blob+off,size);*variant=i;result=(int)size;break;
    }
    free(blob);return result;
}
static bool identity(const unsigned char *s,size_t n,const char *slot,uint64_t aid,uint32_t uid){
    struct owner o;
    if(strncmp(slot,"sdimg_",6)||!owner_fields(s,n,&o)||!has_text(s,n,"TITLE_ID",EXPECTED_TITLE)||!has_text(s,n,"SAVEDATA_DIRECTORY",slot+6))return false;
    return o.aid_value==aid&&o.uid_value==uid;
}
static bool metadata_write_candidate(int fd,int variant,const struct task *t,const unsigned char *sfo,size_t size,double deadline){
    if(variant<0||variant>1||size>BLOB_BYTES-BLOB_HEADER||!ready(deadline))return false;
    struct stat a,b,c;
    if(lstat(t->source,&a)||lstat(t->original,&b)||lstat(t->candidate,&c)||
       !S_ISREG(a.st_mode)||!S_ISREG(b.st_mode)||!S_ISREG(c.st_mode)||c.st_nlink!=1||
       (a.st_dev==c.st_dev&&a.st_ino==c.st_ino)||(b.st_dev==c.st_dev&&b.st_ino==c.st_ino))return false;
    unsigned char *blob=calloc(1,BLOB_BYTES);if(!blob)return false;
    memcpy(blob,"PS5PARAM",8);set32(blob+12,(uint32_t)size);set32(blob+16,BLOB_HEADER);memcpy(blob+BLOB_HEADER,sfo,size);
    uint64_t out=0;struct native_arg arg={.path=t->candidate,.buf=blob,.size=BLOB_BYTES,.out=&out};errno=0;
    int r=ioctl(fd,write_cmds[variant],&arg);int err=errno;free(blob);
    printf("PARAM_WRITE_STAGED_ONLY rc=%d errno=%d\n",r,r<0?err:0);return r>=0;
}
static bool compare_raw(const struct task *t,uint64_t size,double deadline){
    int a=open(t->source,O_RDONLY|O_NOFOLLOW),b=open(t->candidate,O_RDONLY|O_NOFOLLOW);
    unsigned char *x=malloc(READ_CHUNK),*y=malloc(READ_CHUNK);bool ok=a>=0&&b>=0&&x&&y;
    uint64_t pos=0,inside=0,tail=0;
    while(ok&&pos<size){
        if(!validtime(deadline)){ok=false;break;}
        size_t len=size-pos<READ_CHUNK?(size_t)(size-pos):READ_CHUNK;
        if(pread(a,x,len,(off_t)pos)!=(ssize_t)len||pread(b,y,len,(off_t)pos)!=(ssize_t)len){ok=false;break;}
        for(size_t i=0;i<len;i++)if(x[i]!=y[i]){
            uint64_t p=pos+i;
            if(p>=0xc00&&p<0x8c20)inside++;
            else if(p>=0xff00&&p<0x10000)tail++;
            else{printf("UNEXPECTED_RAW_CHANGE offset=%llu\n",(unsigned long long)p);ok=false;break;}
        }
        pos+=len;
    }
    if(a>=0)close(a);
    if(b>=0)close(b);
    free(x);free(y);
    printf("RAW_DIFF protected=%llu header_tail=%llu\n",(unsigned long long)inside,(unsigned long long)tail);
    return ok&&pos==size&&inside>0;
}
static bool stage_candidate(int dev,struct task *t,const struct source_entry *e,double deadline){
    if(!ready(deadline)||!geometry(t->source,e->size)||!geometry(t->original,e->size)||
       !copynew(t->source,t->candidate,e->size,e->sha,NULL,NULL,deadline))return false;
    unsigned char *a=malloc(BLOB_BYTES),*b=malloc(BLOB_BYTES),*c=malloc(BLOB_BYTES);bool ok=false;
    if(a&&b&&c){
        int v=-1,vc=-1;
        int na=metadata_read(dev,t->source,a,&v),nb=metadata_read(dev,t->original,b,&v),nc=metadata_read(dev,t->candidate,c,&vc);
        ok=na>0&&nb>0&&nc==na&&identity(a,(size_t)na,e->name,SOURCE_AID,SOURCE_UID)&&
            identity(b,(size_t)nb,e->name,t->local?SOURCE_AID:TARGET_AID,t->local?SOURCE_UID:TARGET_UID)&&!memcmp(a,c,(size_t)na)&&
            resign_owner(a,(size_t)na,SOURCE_AID,SOURCE_UID,TARGET_AID,TARGET_UID)&&
            metadata_write_candidate(dev,vc,t,a,(size_t)na,deadline);
        if(ok){
            int n=metadata_read(dev,t->candidate,c,&vc);
            ok=n==na&&identity(c,(size_t)n,e->name,TARGET_AID,TARGET_UID)&&!memcmp(a,c,(size_t)na);
        }
    }
    free(a);free(b);free(c);
    if(!ok||!ready(deadline)||!compare_raw(t,e->size,deadline))return false;
    /* Accepted change regions are specific to the observed native operation,
       not a guarantee of game loadability. Rehash both original inputs. */
    ok=digest_path(t->source,e->size,e->sha,NULL,-1,NULL,deadline)&&
        digest_path(t->original,e->size,t->origsha,NULL,-1,NULL,deadline);
    if(ok){int fd=open(t->candidate,O_RDWR|O_NOFOLLOW);if(fd<0)ok=false;else{if(fsync(fd))ok=false;if(close(fd))ok=false;}}
    if(ok)ok=digest_path(t->candidate,e->size,NULL,t->newsha,-1,NULL,deadline);
    if(ok)printf("CANDIDATE_VERIFIED %s %s\n",e->name,t->newsha);
    return ok;
}
static bool statmatches(const char *path,const struct stat *st){
    struct stat now;return !lstat(path,&now)&&same_stat(&now,st);
}
static void cleanup_one(const char *p,const struct stat *st,bool valid){
    if(valid&&statmatches(p,st)){if(unlink(p))printf("TEMP_CLEANUP_FAILED %s errno=%d\n",p,errno);}
}

#define BASE "/data/saveprobe-v09"
#define MARKER BASE "/active"
#define META_CAP 8300
#define TEXT_LIMIT (8u*1024u*1024u)
static bool hex_ok(const char *s,size_t n){return strlen(s)==n&&strspn(s,"0123456789abcdef")==n;}
static bool db_exec(sqlite3 *db,const char *sql){
 char *err=NULL;int rc=sqlite3_exec(db,sql,NULL,NULL,&err);
 if(rc!=SQLITE_OK)printf("SQL_ERROR %d %s\n",rc,err?err:sqlite3_errmsg(db));
 sqlite3_free(err);return rc==SQLITE_OK;
}
static bool int_query(sqlite3 *db,const char *q,sqlite3_int64 *v){
 sqlite3_stmt *st=NULL;bool ok=sqlite3_prepare_v2(db,q,-1,&st,NULL)==SQLITE_OK;
 if(ok)ok=sqlite3_step(st)==SQLITE_ROW&&sqlite3_column_type(st,0)==SQLITE_INTEGER;
 if(ok){*v=sqlite3_column_int64(st,0);ok=sqlite3_step(st)==SQLITE_DONE;}
 sqlite3_finalize(st);return ok;
}
static bool text_query(sqlite3 *db,const char *q,const char *want){
 sqlite3_stmt *st=NULL;bool ok=sqlite3_prepare_v2(db,q,-1,&st,NULL)==SQLITE_OK;
 if(ok)ok=sqlite3_step(st)==SQLITE_ROW&&sqlite3_column_type(st,0)==SQLITE_TEXT&&!strcmp((const char*)sqlite3_column_text(st,0),want)&&sqlite3_step(st)==SQLITE_DONE;
 sqlite3_finalize(st);return ok;
}
static bool sidecar_ok(const char *path,bool journal){
 struct stat s;if(lstat(path,&s))return errno==ENOENT;
 if(!S_ISREG(s.st_mode)||s.st_nlink!=1)return false;
 if(!s.st_size)return true;
 if(!journal)return false;
 unsigned char b[8];int fd=open(path,O_RDONLY|O_NOFOLLOW);if(fd<0)return false;
 bool ok=read(fd,b,8)==8;close(fd);for(size_t i=0;i<8&&ok;i++)if(b[i])ok=false;return ok;
}
static bool db_header(void){
 if(!sidecar_ok(PROBE_DB "-wal",false)||!sidecar_ok(PROBE_DB "-journal",true))return false;
 unsigned char h[100];struct stat st;int fd=open(PROBE_DB,O_RDONLY|O_NOFOLLOW);if(fd<0)return false;
 bool ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_nlink==1&&st.st_size>=100&&st.st_size<=64*1024*1024&&pread(fd,h,100,0)==100&&!memcmp(h,"SQLite format 3\0",16)&&h[18]==1&&h[19]==1;close(fd);return ok;
}
static bool db_known(sqlite3 *db){
 sqlite3_int64 n=-1;
 return int_query(db,"SELECT count(*) FROM sqlite_master WHERE type='trigger' AND tbl_name='savedata' COLLATE NOCASE",&n)&&n==0&&
 (text_query(db,"PRAGMA journal_mode","delete")||text_query(db,"PRAGMA journal_mode","persist")||text_query(db,"PRAGMA journal_mode","truncate"));
}
#include "meta-v09.h"
#include "native-rows-v11.h"
#include "first-v13.h"
static bool local_only_for(const char *title,const char *n){
 return !strncmp(n,"sdimg_sce_bu_",13)||(!strcmp(title,"PPSA38500")&&!strcmp(n,"sdimg_SAVEDATA00"));
}
static bool inventory_matches(sqlite3 *db,const struct snapshot *s){
 sqlite3_stmt *st=NULL;bool seen[MAX_ENTRIES]={0};size_t count=0;int rc=SQLITE_ERROR;
 bool ok=sqlite3_prepare_v2(db,"SELECT dir_name,user_id,account_id FROM savedata WHERE title_id=?1 COLLATE NOCASE",-1,&st,NULL)==SQLITE_OK&&
         sqlite3_bind_text(st,1,s->title,-1,SQLITE_STATIC)==SQLITE_OK;
 while(ok&&(rc=sqlite3_step(st))==SQLITE_ROW){
  const char *name=(const char*)sqlite3_column_text(st,0);char full[256];
  int n=name?snprintf(full,sizeof(full),"sdimg_%s",name):-1;
  if(n<=6||n>=(int)sizeof(full)||!safe_name(full)||sqlite3_column_type(st,1)!=SQLITE_INTEGER||sqlite3_column_type(st,2)!=SQLITE_INTEGER||
     sqlite3_column_int64(st,1)!=TARGET_UID||sqlite3_column_int64(st,2)!=(sqlite3_int64)TARGET_AID||++count>MAX_ENTRIES){ok=false;break;}
  if(local_only_for(s->title,full))continue;
  size_t i=0;for(;i<s->count;i++)if(!strcmp(full,s->entries[i].name))break;
  if(i==s->count||seen[i]||!strcmp(s->entries[i].meta,"-")){ok=false;break;}
  seen[i]=true;
 }
 if(ok)ok=rc==SQLITE_DONE;
 for(size_t i=0;i<s->count&&ok;i++)if(!local_only_for(s->title,s->entries[i].name)&&!seen[i])ok=false;
 sqlite3_finalize(st);return ok;
}
static bool fill_meta(struct snapshot *s){
 s->inventory_proof=false;
 for(size_t i=0;i<s->count;i++){strcpy(s->entries[i].meta,"-");strcpy(s->entries[i].row,"-");}
 if(!strcmp(s->title,"PPSA93339")||!db_header())return true; /* archive even if DB unsupported */
 sqlite3 *db=NULL;bool ok=sqlite3_open_v2(PROBE_DB,&db,SQLITE_OPEN_READONLY,NULL)==SQLITE_OK;
 if(ok){sqlite3_busy_timeout(db,500);ok=db_exec(db,"BEGIN");}
 if(ok){
  bool schema=row_schema(db)&&db_known(db);
  for(size_t i=0;i<s->count;i++){
   struct entry *e=&s->entries[i];
   if(row_meta(db,s->title,e->name,e->meta)&&schema)
    row_descriptor(db,s->title,e->name,(uint64_t)e->st.st_size,e->row);
  }
  s->inventory_proof=schema&&inventory_matches(db,s);
  ok=db_exec(db,"COMMIT");
 }
 if(db&&sqlite3_close(db)!=SQLITE_OK)ok=false;
 if(!ok)s->inventory_proof=false;
 if(!ok)for(size_t i=0;i<s->count;i++){strcpy(s->entries[i].meta,"-");strcpy(s->entries[i].row,"-");}
 return true;
}
static bool receive_all(int fd,void *buf,size_t len,double deadline){
 unsigned char *p=buf;while(len){if(!validtime(deadline))return false;ssize_t n=recv(fd,p,len,0);
 if(n<0&&errno==EINTR)continue;
 if(n<=0)return false;
 p+=n;len-=(size_t)n;}return true;
}
static bool response_header(int fd,int *status,uint64_t *len,double deadline){
 char line[2048];size_t pos=0;unsigned lines=0;bool got=false;*len=0;*status=-1;
 while(++lines<100){pos=0;do{if(pos>=sizeof(line)-1||!receive_all(fd,line+pos,1,deadline))return false;}while(line[pos++]!='\n');line[pos]=0;
  if(lines==1){if(sscanf(line,"HTTP/1.%*1[01] %d",status)!=1)return false;continue;}
  if(!strcmp(line,"\r\n"))return got;
  if(!strncasecmp(line,"Content-Length:",15)){char *e=NULL;errno=0;unsigned long long v=strtoull(line+15,&e,10);if(got||errno||!e||strcmp(e,"\r\n"))return false;*len=v;got=true;}
  if(!strncasecmp(line,"Transfer-Encoding:",18))return false;
 }return false;
}
static char *request(const char *method,const char *path,const char *body,int *status,double deadline){
 size_t n=body?strlen(body):0;int fd=http_begin(method,path,n,deadline);if(fd<0)return NULL;
 uint64_t len=0;bool ok=(!n||send_all(fd,body,n,deadline))&&response_header(fd,status,&len,deadline)&&len<=TEXT_LIMIT;
 char *out=ok?malloc((size_t)len+1):NULL;
 if(out){ok=receive_all(fd,out,(size_t)len,deadline);out[len]=0;if(!ok){free(out);out=NULL;}}
 close(fd);return out;
}
static bool backup_blob(const struct entry *e,const char *root,const struct snapshot *s,double deadline,unsigned char *buf){
 char sha[65],path[100];sha_hex(e->digest,sha);snprintf(path,sizeof(path),"/v1/blob/%s",sha);
 int st=head_blob(path,deadline);
 return st==200||(st==404&&put_blob(e,root,s,0,path,deadline,buf));
}
static char *manifest_upload(struct snapshot *s,double deadline){
 char root[256];if(!root_path(root,s->uid,s->title))return NULL;
 unsigned char *buf=malloc(READ_CHUNK);struct snapshot *after=calloc(1,sizeof(*after));
 size_t cap=1024+s->count*(META_CAP+1024);char *body=malloc(cap);
 bool ok=buf&&after&&body&&quiet_check(s->uid,0,s->title,true,deadline);
 size_t pos=0;
 if(ok){int n=snprintf(body,cap,"{\"console\":\"%s\",\"uid\":\"%08x\",\"title\":\"%s\",\"files\":[",PROBE_CONSOLE,(unsigned)s->uid,s->title);ok=n>0&&(size_t)n<cap;pos=ok?(size_t)n:0;}
 for(size_t i=0;i<s->count&&ok;i++){
  struct entry *e=&s->entries[i];
  if(strcmp(s->title,"PPSA93339")&&!safe_name(e->name)){ok=false;break;}
  ok=quiet_check(s->uid,0,s->title,true,deadline)&&backup_blob(e,root,s,deadline,buf);
  char sha[65];sha_hex(e->digest,sha);
  int n=snprintf(body+pos,cap-pos,"%s{\"name\":\"%s\",\"bytes\":%llu,\"sha256\":\"%s\",\"meta\":\"%s\"}",i?",":"",e->name,(unsigned long long)e->st.st_size,sha,e->meta);
  if(n<0||(size_t)n>=cap-pos)ok=false;else pos+=(size_t)n;
 }
 if(ok)ok=collect(after,s->uid,s->title)&&same_metadata(s,after)&&fill_meta(after);
 for(size_t i=0;i<s->count&&ok;i++)ok=!strcmp(s->entries[i].meta,after->entries[i].meta)&&!strcmp(s->entries[i].row,after->entries[i].row);
 if(ok)ok=quiet_check(s->uid,0,s->title,true,deadline);
 if(ok){
  int n=snprintf(body+pos,cap-pos,"],\"rows\":{");ok=n>0&&(size_t)n<cap-pos;if(ok)pos+=(size_t)n;
  bool first=true;
  for(size_t i=0;i<s->count&&ok;i++){
   struct entry *e=&s->entries[i];if(!strcmp(e->row,"-"))continue;
   n=snprintf(body+pos,cap-pos,"%s\"%s\":\"%s\"",first?"":",",e->name,e->row);
   ok=n>0&&(size_t)n<cap-pos;if(ok)pos+=(size_t)n;first=false;
  }
  if(ok){
   bool proof=empty_proof(s);
   if(proof)ok=empty_proof(after)&&quiet_check(s->uid,0,s->title,true,deadline);
   n=snprintf(body+pos,cap-pos,"},\"empty_proof\":%s,\"inventory_proof\":%s}",proof?"true":"false",s->inventory_proof&&after->inventory_proof?"true":"false");
   if(n<0||(size_t)n>=cap-pos)ok=false;
  }
 }
 free(buf);free(after);if(!ok){free(body);return NULL;}return body;
}
static bool observe_title(const char *title,struct snapshot **out,char sid[65]){
 double deadline=mono()+180;struct snapshot *s=take_snapshot(TARGET_UID,title,0,deadline);
 if(!s)return false;
 fill_meta(s);char *body=manifest_upload(s,deadline);
 int status=0;char *r=body?request("POST","/v1/snapshot",body,&status,deadline):NULL;free(body);
 bool ok=r&&(status==200||status==201);
 if(ok){r[strcspn(r,"\r\n")]=0;ok=hex_ok(r,64);}
 if(ok){strcpy(sid,r);printf("NAS_BACKUP_VERIFIED %s %s\n",title,sid);}
 free(r);if(ok&&out)*out=s;else free(s);return ok;
}
struct planned {struct task t;char name[256],sha[65],oldsha[65],oldmeta[META_CAP],meta[META_CAP],row[ROW_CAP],tree[65],sfo_sha[65];uint64_t size,aid;uint32_t uid;size_t idx;bool deleted,ppr;};
#include "ppr-v13.h"
static bool local_only(const char *n){return local_only_for(active_title,n);}
static bool parse_plan(char *body,const struct snapshot *before,struct planned *p,size_t *count,char id[33],bool *first,bool *legacy){
 char *line=strsep(&body,"\n");if(!line)return false;
 char *tag=strchr(line,'\t');*first=false;*legacy=false;
 if(tag){*tag++=0;
  if(!strcmp(tag,"FIRST"))*first=true;
  else if(!strcmp(tag,"LEGACY"))*legacy=true;
  else if(!strcmp(tag,"FIRST,LEGACY"))*first=*legacy=true;
  else return false;
 }
 if(!PROBE_EXPERIMENTAL_NATIVE&&(*first||*legacy))return false;
 if(*first?(!before->missing||before->count):(before->missing||!before->count))return false;
 if(!hex_ok(line,32))return false;
 strcpy(id,line);*count=0;
 while((line=strsep(&body,"\n"))!=NULL){if(!*line)continue;if(*count>=MAX_ENTRIES)return false;
  char *f[7];for(int i=0;i<7;i++)f[i]=strsep(&line,"\t");
  char *row=line;bool deletion=row&&!strncmp(row,"DEL:",4);
  if(deletion&&!PROBE_EXPERIMENTAL_NATIVE)return false;
  if(!f[6]||!safe_name(f[0])||local_only(f[0])||
     (deletion?(*first||strcmp(f[2],"-")||strcmp(f[6],"-")||!before->inventory_proof):(!hex_ok(f[2],64)||!strcmp(f[6],"-")))||
     !(hex_ok(f[4],64)||!strcmp(f[4],"-"))||strlen(f[5])>=META_CAP||strlen(f[6])>=META_CAP)return false;
  struct planned *q=&p[(*count)++];strcpy(q->name,f[0]);strcpy(q->sha,f[2]);strcpy(q->oldsha,f[4]);strcpy(q->oldmeta,f[5]);strcpy(q->meta,f[6]);
  char *end=NULL;errno=0;q->size=strtoull(f[1],&end,10);if(errno||!end||*end||!q->size)return false;
  if(strcmp(f[3],PROBE_PEER_CONSOLE))return false;
  q->uid=PROBE_PEER_UID;q->aid=PROBE_PEER_AID;
  if(q->uid==TARGET_UID)return false;
  for(size_t j=0;j+1<*count;j++)if(!strcmp(p[j].name,q->name))return false;
  size_t i=0;for(;i<before->count;i++)if(!strcmp(before->entries[i].name,q->name))break;
  q->idx=i;q->deleted=deletion;
  if(i==before->count){
   if(!PROBE_EXPERIMENTAL_NATIVE||deletion)return false;
   struct row_v11 r;
   if((!*first&&(before->missing||!before->count))||!row||strlen(row)>=ROW_CAP||strcmp(f[4],"-")||strcmp(f[5],"-")||!row_parse(row,q->size,&r))return false;
   strcpy(q->row,row);continue;
  }
  if((row&&!deletion)||!strcmp(f[5],"-")||!hex_ok(f[4],64))return false;
  const struct entry *e=&before->entries[i];char sha[65];sha_hex(e->digest,sha);
  if(strcmp(sha,q->oldsha)||strcmp(e->meta,q->oldmeta)||(uint64_t)e->st.st_size!=q->size||e->st.st_nlink!=1||e->st.st_flags||(e->st.st_mode&(S_ISUID|S_ISGID|S_ISTXT)))return false;
  if(deletion){struct row_v11 r;if(strlen(row+4)>=ROW_CAP||strcmp(row+4,e->row)||!row_parse(row+4,q->size,&r))return false;strcpy(q->row,row+4);}
 }
 size_t remain=0;
 for(size_t i=0;i<before->count;i++)if(!local_only(before->entries[i].name)){
  bool del=false;for(size_t j=0;j<*count;j++)if(p[j].deleted&&p[j].idx==i)del=true;
  if(!del)remain++;
 }
 return *count>0&&(*first||remain>0);
}
static bool download(const char *job,struct planned *q,double deadline){
 char path[160];snprintf(path,sizeof(path),"/v1/job/%s/blob/%s",job,q->sha);
 int fd=http_begin("GET",path,0,deadline);if(fd<0)return false;
 int status;uint64_t len;bool ok=response_header(fd,&status,&len,deadline)&&status==200&&len==q->size;
 int out=ok?open(q->t.source,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600):-1;if(out<0)ok=false;
 unsigned char *buf=malloc(READ_CHUNK);if(!buf)ok=false;uint64_t pos=0;struct sha256 h;sha_init(&h);
 while(ok&&pos<len){
  if(!quiet_check(TARGET_UID,0,active_title,false,deadline)){ok=false;break;}
  size_t n=len-pos<READ_CHUNK?(size_t)(len-pos):READ_CHUNK;
  ok=receive_all(fd,buf,n,deadline)&&write_all(out,buf,n);if(ok){sha_update(&h,buf,n);pos+=n;}
 }
 unsigned char dig[32];char hex[65];sha_final(&h,dig);sha_hex(dig,hex);
 if(ok)ok=pos==q->size&&!strcmp(hex,q->sha)&&!fsync(out);
 if(out>=0&&close(out))ok=false;
 close(fd);free(buf);return ok&&ready(deadline);
}
static bool full_match(const struct snapshot *before,const struct planned *p,size_t count,bool original,double deadline){
 struct snapshot *s=take_snapshot(TARGET_UID,active_title,0,deadline);if(!s)return false;
 size_t added=0,removed=0;
 for(size_t j=0;j<count;j++)if(p[j].t.renamed){if(p[j].deleted)removed++;else if(p[j].idx==before->count)added++;}
 bool ok=removed<=before->count&&s->count==before->count+added-removed;
 if(original&&(added||removed))ok=false;
 for(size_t i=0;i<s->count&&ok;i++){
  const struct entry *b=&s->entries[i],*a=NULL;const struct planned *q=NULL;
  for(size_t j=0;j<before->count;j++)if(!strcmp(b->name,before->entries[j].name)){a=&before->entries[j];break;}
  for(size_t j=0;j<count;j++)if(p[j].t.renamed&&!strcmp(p[j].name,b->name)){q=&p[j];break;}
  char expected[65],actual[65];sha_hex(b->digest,actual);
  if(q&&q->deleted)ok=false;
  else if(q){
   const struct stat *st=&q->t.temp_stat;
   ok=!strcmp(actual,q->t.newsha)&&(uint64_t)b->st.st_size==q->size&&b->st.st_mode==st->st_mode&&
      b->st.st_uid==st->st_uid&&b->st.st_gid==st->st_gid&&b->st.st_flags==st->st_flags&&b->st.st_nlink==1;
  }else if(a){sha_hex(a->digest,expected);ok=!strcmp(expected,actual)&&same_stat(&a->st,&b->st);}
  else ok=false;
 }
 free(s);return ok&&ready(deadline);
}
#include "update-v09.h"
#include "create-v11.h"
static bool db_backup(sqlite3 *db,const char *stage,const struct snapshot *s,char sha[65],double deadline){
 char file[512];if(!make_path(file,stage,"before.db"))return false;int fd=open(file,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);if(fd<0)return false;if(close(fd))return false;
 sqlite3 *dest=NULL;bool ok=sqlite3_open_v2(file,&dest,SQLITE_OPEN_READWRITE,NULL)==SQLITE_OK;
 sqlite3_backup *b=ok?sqlite3_backup_init(dest,"main",db,"main"):NULL;ok=b!=NULL;int rc=SQLITE_ERROR;
 if(b){while(ready(deadline)){rc=sqlite3_backup_step(b,64);if(rc!=SQLITE_OK)break;}ok=sqlite3_backup_finish(b)==SQLITE_OK&&rc==SQLITE_DONE;}
 if(ok)ok=text_query(dest,"PRAGMA quick_check","ok");
 if(dest&&sqlite3_close(dest)!=SQLITE_OK)ok=false;
 if(ok){fd=open(file,O_RDWR|O_NOFOLLOW);if(fd<0)ok=false;else{if(fsync(fd))ok=false;if(close(fd))ok=false;}}
 struct entry e={0};strcpy(e.name,"before.db");unsigned char *buf=malloc(READ_CHUNK);
 if(ok)ok=buf&&!lstat(file,&e.st)&&S_ISREG(e.st.st_mode)&&e.st.st_size>0&&e.st.st_size<=64*1024*1024&&hash_entry(&e,stage,TARGET_UID,0,active_title,deadline,buf);
 if(ok){sha_hex(e.digest,sha);ok=backup_blob(&e,stage,s,deadline,buf);}
 free(buf);return ok;
}
static bool persist_marker(const char *id){
 int fd=open(MARKER,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);if(fd<0)return false;
 bool ok=write_all(fd,id,strlen(id))&&!fsync(fd);if(close(fd))ok=false;
 fd=open(BASE,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(fd<0)return false;
 if(fsync(fd))ok=false;
 close(fd);return ok;
}
static bool clear_marker(void){int fd=open(BASE,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(fd<0)return false;bool ok=!unlink(MARKER)&&!fsync(fd);close(fd);return ok;}
static bool cancel_preparation(const char *id,bool marked,double deadline){
 if(!ready(deadline))return false;
 struct snapshot *s=take_snapshot(TARGET_UID,active_title,0,deadline);if(!s)return false;
 fill_meta(s);char *body=manifest_upload(s,deadline);free(s);
 if(!body)return false;
 char path[128];int status=0;snprintf(path,sizeof(path),"/v1/cancel-prepare/%s",id);
 char *reply=request("POST",path,body,&status,deadline);free(body);
 bool ok=reply&&status==200;free(reply);
 if(ok&&marked&&!clear_marker())return false;
 if(ok){printf("PREPARATION_CANCELLED %s; target unchanged\n",active_title);notify("Experiment skipped. Original saves verified; backup only.");}
 return ok;
}
static bool task_paths(struct planned *q,const char *root,const char *stage,const char *id){
 struct task *t=&q->t;char sub[384];strcpy(t->origsha,q->oldsha);
 if(!make_path(t->live,root,q->name))return false;
 #define PATH_FIELD(field,prefix) do{int nn=snprintf(sub,sizeof(sub),prefix "%s",q->name);if(nn<0||(size_t)nn>=sizeof(sub)||!make_path(t->field,stage,sub))return false;}while(0)
 PATH_FIELD(source,"source-");PATH_FIELD(original,"original-");PATH_FIELD(candidate,"candidate-");
 #undef PATH_FIELD
 int n=snprintf(sub,sizeof(sub),".sp9-%s-new-%s",id,q->name);if(n<0||(size_t)n>=sizeof(sub)||!make_path(t->temp,root,sub))return false;
 n=snprintf(sub,sizeof(sub),".sp9-%s-old-%s",id,q->name);return n>0&&(size_t)n<sizeof(sub)&&make_path(t->rollback,root,sub);
}
static bool restore(const char *title,struct snapshot *before,char *plan){
 strcpy(active_title,title);double deadline=mono()+360;char id[33]={0},path[128],root[256],stage[256];size_t n=0;
 struct planned *p=calloc(MAX_ENTRIES,sizeof(*p));sqlite3 *db=NULL;int dev=-1,dirfd=-1,status=0;bool tx=false,success=false,db_committed=false,uncertain=false,marked=false;size_t installed=0;const struct entry *template=NULL;bool additions=false,deletions=false,legacy=false,first=false,authorized=false;
 struct entry *donor_entry=calloc(1,sizeof(*donor_entry));char donor_title[10];struct stat donor_folder;strcpy(donor_title,title);
 if(!p||!donor_entry||!parse_plan(plan,before,p,&n,id,&first,&legacy)||!ready(deadline)||!root_path(root,TARGET_UID,title))goto done;
 for(size_t i=0;i<n;i++){if(p[i].deleted)deletions=true;else if(*p[i].row)additions=true;}
 if(first){
  if(!additions||!empty_proof(before))goto done;
  sqlite3 *rd=NULL;bool found=sqlite3_open_v2(PROBE_DB,&rd,SQLITE_OPEN_READONLY,NULL)==SQLITE_OK;
  if(found)found=db_known(rd)&&row_schema(rd)&&title_empty(rd,title)&&donor(rd,title,donor_entry,donor_title,&donor_folder);
  if(rd&&sqlite3_close(rd)!=SQLITE_OK)found=false;
  if(!found){puts("FIRST_SAVE_BLOCKED no validated local donor");goto done;}
  template=donor_entry;
 }else if(additions){
  for(size_t i=0;i<before->count;i++){
   const struct entry *e=&before->entries[i];struct row_v11 r;
   bool deleting=false;for(size_t j=0;j<n;j++)if(p[j].deleted&&p[j].idx==i)deleting=true;
   if(!deleting&&!local_only(e->name)&&row_parse(e->row,(uint64_t)e->st.st_size,&r)&&strcmp(e->meta,"-")&&e->st.st_nlink==1&&!e->st.st_flags&&
     !(e->st.st_mode&(S_ISUID|S_ISGID|S_ISTXT))){template=e;break;}
  }
  if(!template){puts("NATIVE_ADD_BLOCKED no validated same-title template");goto done;}
 }
 if(!persist_marker(id))goto done;
 marked=true;int sl=snprintf(stage,sizeof(stage),BASE "/job-%s",id);if(sl<0||(size_t)sl>=sizeof(stage)||mkdir(stage,0700))goto done;
 notify("Sync incoming. Keep games closed until ready.");
 dev=open("/dev/pfsctldev",O_RDONLY);if(dev<0&&!legacy)goto done;
 if(!first){dirfd=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(dirfd<0)goto done;}
 for(size_t i=0;i<n;i++){
  struct planned *q=&p[i];struct task *t=&q->t;bool added=*q->row!=0&&!q->deleted;
  const struct entry *e=added?template:&before->entries[q->idx];
  if(!task_paths(q,root,stage,id))goto done;
  if(q->deleted){
   if(!copynew(t->live,t->original,q->size,q->oldsha,NULL,NULL,deadline)||
      !copynew(t->original,t->rollback,q->size,q->oldsha,&e->st,&t->rollback_stat,deadline))goto done;
   t->rollback_valid=true;t->needs=true;continue;
  }
  if(!download(id,q,deadline))goto done;
  if(added){
   struct stat st;if(!lstat(t->live,&st)||errno!=ENOENT)goto done;
   t->local=true;strcpy(t->origsha,q->sha);
   if(!copynew(t->source,t->original,q->size,q->sha,NULL,NULL,deadline))goto done;
  }else if(!copynew(t->live,t->original,q->size,q->oldsha,NULL,NULL,deadline))goto done;
  source_uid=q->uid;source_aid=q->aid;struct source_entry src={q->name,q->size,q->sha};
  q->ppr=legacy&&ppr_geometry(t->source,q->size);
  if(q->ppr){if(!ppr_stage(t,&src,stage,q->tree,q->sfo_sha,&uncertain,deadline))goto done;}
  else if(dev<0||!stage_candidate(dev,t,&src,deadline))goto done;
  t->needs=added||strcmp(t->newsha,t->origsha)!=0;
  if(t->needs&&!first){if(!copynew(t->candidate,t->temp,q->size,t->newsha,&e->st,&t->temp_stat,deadline))goto done;t->temp_valid=true;
   if(!added){if(!copynew(t->original,t->rollback,q->size,t->origsha,&e->st,&t->rollback_stat,deadline))goto done;
   t->rollback_valid=true;}}
 }
 if(dev>=0)close(dev);
 dev=-1;
 if(!full_match(before,p,n,true,deadline)||(!first&&fsync(dirfd))||(first&&!empty_proof(before))||!db_header())goto done;
 if(additions||legacy){
  unsigned char *buf=malloc(READ_CHUNK);bool ok=buf!=NULL;
  for(size_t i=0;i<n&&ok;i++)if(!p[i].deleted&&(*p[i].row||p[i].ppr)){
   struct entry e={0};const char *name=strrchr(p[i].t.candidate,'/');
   if(!name||strlen(name+1)>=sizeof(e.name)){ok=false;break;}
   strcpy(e.name,name+1);
   char sha[65];
   ok=!lstat(p[i].t.candidate,&e.st)&&hash_entry(&e,stage,TARGET_UID,0,title,deadline,buf);
   if(ok){sha_hex(e.digest,sha);ok=!strcmp(sha,p[i].t.newsha)&&backup_blob(&e,stage,before,deadline,buf);}
  }
  free(buf);if(!ok)goto done;
 }
 if(sqlite3_open_v2(PROBE_DB,&db,SQLITE_OPEN_READWRITE,NULL)!=SQLITE_OK)goto done;
 sqlite3_busy_timeout(db,1000);sqlite3_int64 version=-1,locked=-2;char dbsha[65];
 if(!db_known(db)||!text_query(db,"PRAGMA quick_check","ok")||!db_rows_v11(db,p,n,false)||(deletions&&!inventory_matches(db,before))||(first&&!title_empty(db,title))||!int_query(db,"PRAGMA data_version",&version)||!db_backup(db,stage,before,dbsha,deadline))goto done;
 if(additions||deletions){
  char dbfile[512];sqlite3 *trial=NULL;
  char original[512];struct stat st;
  bool ok=make_path(original,stage,"before.db")&&make_path(dbfile,stage,"trial.db")&&!lstat(original,&st)&&
   copynew(original,dbfile,(uint64_t)st.st_size,dbsha,NULL,NULL,deadline)&&sqlite3_open_v2(dbfile,&trial,SQLITE_OPEN_READWRITE,NULL)==SQLITE_OK;
  if(ok)ok=db_exec(trial,"BEGIN IMMEDIATE");
  for(size_t i=0;i<n&&ok;i++)if(*p[i].row&&!p[i].deleted)ok=insert_from_title(trial,&p[i],template,donor_title);
  for(size_t i=0;i<n&&ok;i++)if(p[i].deleted)ok=delete_native_row(trial,&p[i]);
  if(ok)ok=text_query(trial,"PRAGMA quick_check","ok");
  if(trial){if(!db_exec(trial,"ROLLBACK")||sqlite3_close(trial)!=SQLITE_OK)ok=false;}
  if(!ok||!ready(deadline)){puts("NATIVE_ADD_BLOCKED DB rehearsal failed");goto done;}
  puts("NATIVE_DYNAMIC_DB_REHEARSAL_OK");
 }
 size_t cap=128+n*480;char *body=malloc(cap);if(!body)goto done;size_t pos=(size_t)snprintf(body,cap,"%s\n",dbsha);
 for(size_t i=0;i<n;i++){
  int len=p[i].ppr?snprintf(body+pos,cap-pos,"%s\t%s\t%s\t%s\n",p[i].name,p[i].t.newsha,p[i].tree,p[i].sfo_sha):
          snprintf(body+pos,cap-pos,"%s\t%s\n",p[i].name,p[i].deleted?"-":p[i].t.newsha);
  if(len<0||(size_t)len>=cap-pos){free(body);goto done;}pos+=(size_t)len;
 }
 snprintf(path,sizeof(path),"/v1/ready/%s",id);char *reply=request("POST",path,body,&status,deadline);free(body);
 bool allowed=reply&&status==200;free(reply);if(!allowed)goto done;
 authorized=true;
 if(!ready(deadline))goto done;
 if(!db_exec(db,"PRAGMA synchronous=FULL")||!db_exec(db,"BEGIN IMMEDIATE"))goto done;
 tx=true;
 if(!int_query(db,"PRAGMA data_version",&locked)||locked!=version||!db_known(db)||!db_rows_v11(db,p,n,false)||(deletions&&!inventory_matches(db,before))||!full_match(before,p,n,true,deadline)||(first&&(!title_empty(db,title)||!first_absent(title))))goto done;
 if(first){
  puts("FIRST_SAVE_DIRECTORY_INTENT");
  if(!ready(deadline)||!log_sync()||!first_mkdir(root,&donor_folder))goto done;
  dirfd=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(dirfd<0)goto done;
  for(size_t i=0;i<n;i++){struct planned *q=&p[i];struct task *t=&q->t;
   if(!copynew(t->candidate,t->temp,q->size,t->newsha,&template->st,&t->temp_stat,deadline))goto done;
   t->temp_valid=true;
  }
  if(fsync(dirfd)||!full_match(before,p,n,true,deadline))goto done;
 }
 int changes=sqlite3_total_changes(db);
 /* Insert new rows before any existing template row can be updated. Still uncommitted. */
 for(size_t i=0;i<n;i++)if(*p[i].row&&!p[i].deleted&&(!ready(deadline)||!insert_from_title(db,&p[i],template,donor_title)))goto done;
 for(size_t i=0;i<n;i++){
  struct planned *q=&p[i];struct task *t=&q->t;
  if(!ready(deadline))goto done;
  if(q->deleted){
   if(!statmatches(t->rollback,&t->rollback_stat)||!statmatches(t->live,&before->entries[q->idx].st)||!delete_native_row(db,q))goto done;
   printf("NATIVE_DELETE_INTENT %s %s\n",q->name,q->oldsha);
   if(!log_sync()||!ready(deadline)||unlink(t->live))goto done;
   t->renamed=true;installed++;
   struct stat absent;
   if(fsync(dirfd)||!lstat(t->live,&absent)||errno!=ENOENT||!digest_path(t->rollback,q->size,q->oldsha,NULL,-1,NULL,deadline))goto done;
   continue;
  }
  if(!*q->row&&!update_row(db,q))goto done;
  if(!t->needs)continue;
  if(!statmatches(t->temp,&t->temp_stat))goto done;
  if(*q->row){
   struct stat st;
   if(!lstat(t->live,&st)||errno!=ENOENT)goto done;
   printf("NATIVE_ADD_INTENT %s %s\n",q->name,t->newsha);
   if(!log_sync()||!ready(deadline)||link(t->temp,t->live))goto done;
   t->renamed=true;installed++;
   if(unlink(t->temp))goto done;
   t->temp_valid=false;
  }else{
   if(!statmatches(t->rollback,&t->rollback_stat)||!statmatches(t->live,&before->entries[q->idx].st))goto done;
   printf("REPLACE_INTENT %s %s %s\n",q->name,t->origsha,t->newsha);
   if(!log_sync()||!ready(deadline)||rename(t->temp,t->live))goto done;
   t->renamed=true;t->temp_valid=false;installed++;
  }
  if(fsync(dirfd)||!digest_path(t->live,q->size,t->newsha,NULL,-1,NULL,deadline))goto done;
 }
 if(sqlite3_total_changes(db)-changes!=(int)n||(first&&!title_count(db,title,n))||!db_rows_v11(db,p,n,true)||!full_match(before,p,n,false,deadline)||!ready(deadline)||!log_sync())goto done;
 if(!db_exec(db,"COMMIT")){if(sqlite3_get_autocommit(db)){tx=false;uncertain=true;}goto done;}
 tx=false;db_committed=true;
 if((first&&!title_count(db,title,n))||!db_rows_v11(db,p,n,true)||!text_query(db,"PRAGMA quick_check","ok")||!full_match(before,p,n,false,deadline))goto done;
 if(sqlite3_close(db)!=SQLITE_OK)goto done;
 db=NULL;
 struct snapshot *after=take_snapshot(TARGET_UID,title,0,deadline);char *final=NULL;
 if(after){fill_meta(after);final=manifest_upload(after,deadline);free(after);}
 snprintf(path,sizeof(path),"/v1/complete/%s",id);reply=final?request("POST",path,final,&status,deadline):NULL;free(final);
 success=reply&&status==200;free(reply);
 if(success){printf("SYNC_VERIFIED %s slots=%zu\n",title,n);if(!clear_marker()){success=false;uncertain=true;}}
 done:
 if(tx&&db){if(!db_exec(db,"ROLLBACK")||!sqlite3_get_autocommit(db)||!db_rows_v11(db,p,n,false))uncertain=true;tx=false;}
 if(db)sqlite3_close(db);
 if(dev>=0)close(dev);
 /* No automatic reversal after a partial commit: preserve all recovery copies and
    stop the agent. A game launch/power loss makes blind rollback unsafe. */
 if(success||(!installed&&!db_committed&&!uncertain)){for(size_t i=0;p&&i<n;i++){cleanup_one(p[i].t.temp,&p[i].t.temp_stat,p[i].t.temp_valid);cleanup_one(p[i].t.rollback,&p[i].t.rollback_stat,p[i].t.rollback_valid);}}
 bool cancelled=false;
 if(dirfd>=0){if(fsync(dirfd)&&!success)uncertain=true;close(dirfd);}
 if(!success&&!authorized&&(additions||deletions||legacy)&&*id&&!installed&&!db_committed&&!uncertain){
  bool clean=true;
  for(size_t i=0;i<n;i++){
   struct stat st;struct task *t=&p[i].t;
   if((*t->temp&&(!lstat(t->temp,&st)||errno!=ENOENT))||(*t->rollback&&(!lstat(t->rollback,&st)||errno!=ENOENT)))clean=false;
  }
  if(clean)cancelled=cancel_preparation(id,marked,mono()+90);
 }
 if(!success&&!cancelled&&*id){snprintf(path,sizeof(path),"/v1/fail/%s",id);char *r=request("POST",path,"",&status,mono()+15);free(r);}
 if(success){
  for(size_t i=0;i<n;i++){unlink(p[i].t.source);unlink(p[i].t.original);unlink(p[i].t.candidate);}
  char dbfile[512];if(make_path(dbfile,stage,"before.db"))unlink(dbfile);if((additions||deletions)&&make_path(dbfile,stage,"trial.db"))unlink(dbfile);rmdir(stage);
  notify("Saves synchronized. Checking remaining work.");
 }
 else if(!cancelled){printf("SYNC_BLOCKED %s installed=%zu db_committed=%d uncertain=%d marked=%d\n",title,installed,db_committed,uncertain,marked);notify("Sync blocked. Do not retry; check log.");}
 free(donor_entry);free(p);return success||cancelled;
}
#include "zelda-v10.h"
/* Recovery is limited by the paused server's explicit grant to a known
 * interrupted Zelda job. A fresh complete target snapshot must match exactly.
 * The only console write here is removing the matching local job marker. */
static bool recover_zelda_marker(void){
 struct stat before,after;
 int fd=open(MARKER,O_RDONLY|O_NOFOLLOW);
 if(fd<0)return false;
 char id[33]={0};
 bool ok=!fstat(fd,&before)&&S_ISREG(before.st_mode)&&before.st_nlink==1&&before.st_size==32&&
         pread(fd,id,32,0)==32&&hex_ok(id,32)&&!lstat(MARKER,&after)&&same_stat(&before,&after);
 if(close(fd))ok=false;
 if(!ok)return false;
 char path[128];int status=0;
 snprintf(path,sizeof(path),"/v1/recovery/%s",id);
 char *reply=request("GET",path,NULL,&status,mono()+15);
 ok=reply&&status==200;free(reply);
 if(!ok){puts("ZELDA_RECOVERY_NOT_AUTHORIZED");return false;}
 strcpy(active_title,"PPSA93339");double deadline=mono()+180;
 if(!ready(deadline))return false;
 // Require the normal idle interval before obtaining fresh recovery evidence.
 for(unsigned i=0;i<SETTLE_SECONDS;i++){
  if(!ready(deadline))return false;
  struct timespec wait={1,0};if(nanosleep(&wait,NULL))return false;
 }
 struct snapshot *snap=take_snapshot(TARGET_UID,active_title,0,deadline);
 if(!snap||snap->missing||!snap->count){free(snap);return false;}
 fill_meta(snap);
 char *body=manifest_upload(snap,deadline);free(snap);
 if(!body)return false;
 snprintf(path,sizeof(path),"/v1/recover-zelda/%s",id);
 reply=request("POST",path,body,&status,deadline);free(body);
 ok=reply&&status==200;free(reply);
 if(!ok||!ready(deadline)||lstat(MARKER,&after)||!same_stat(&before,&after)||!clear_marker())return false;
 puts("ZELDA_RECOVERY_VERIFIED; marker cleared; backup only");
 notify("Zelda recovery verified. Backups retained.");
 return true;
}
static bool run_title(const char *title,bool claim){
 if(!valid_title(title)||strncmp(title,"PPSA",4))return true;
 char sid[65];struct snapshot *s=NULL;
 if(!observe_title(title,claim?&s:NULL,sid))return false;
 if(!claim)return true;
 struct stat marker;if(!lstat(MARKER,&marker)||errno!=ENOENT){free(s);return false;}
 char path[128];snprintf(path,sizeof(path),"/v1/claim/%s/%s",title,sid);
 int status=0;char *r=request("POST",path,"",&status,mono()+30);
 bool ok=r!=NULL;
 if(r&&status==200)ok=!strcmp(title,"PPSA93339")?zrestore(title,s,r):restore(title,s,r);
 else if(r&&status==409){printf("NO CLAIM %s (possibly already caught up or conflict)\n",title);ok=true;}
 else ok=false;
 free(r);free(s);return ok;
}
static char previous[32]="";
static bool service_work(void){
 int status=0;char *r=request("GET","/v1/work",NULL,&status,mono()+20);if(!r||status!=200){free(r);return false;}
 bool ok=true;char *ptr=r,*line;
 while((line=strsep(&ptr,"\n"))!=NULL){if(!*line)continue;
  if(!valid_title(line)||strncmp(line,"PPSA",4)||!quiet_check(TARGET_UID,0,line,true,mono()+3)){ok=false;break;}
  previous[0]=0;
  if(!run_title(line,true)){ok=false;break;}
 }
 free(r);return ok;
}
static bool refresh_list(const char *endpoint){
 int status=0;char *r=request("GET",endpoint,NULL,&status,mono()+15);
 if(!r||status!=200){free(r);return false;}
 bool ok=true;char *ptr=r,*line;
 while((line=strsep(&ptr,"\n"))!=NULL){
  if(!*line)continue;
  if(!valid_title(line)||strncmp(line,"PPSA",4)||!quiet_check(TARGET_UID,0,line,true,mono()+3)||!run_title(line,false)){ok=false;break;}
 }
 free(r);return ok;
}
static bool refresh_enrolled(void){return refresh_list("/v2/enrolled");}
static void report(const char *state){
 int status=0;char *r=request("POST","/v2/heartbeat",state,&status,mono()+4);free(r);
}
static bool assessment(bool checked){int status=0;
 char *r=checked?request("GET","/v2/assessment",NULL,&status,mono()+10):NULL;
 const char *state="WAIT";
 if(r&&status==200){r[strcspn(r,"\r\n")]=0;
  if(!strcmp(r,"READY")||!strcmp(r,"PAUSED")||!strcmp(r,"BLOCKED")||!strcmp(r,"WAIT")||!strcmp(r,"PENDING"))state=r;
 }
 bool resume_refresh=!strcmp(previous,"PAUSED")&&(!strcmp(state,"READY")||!strcmp(state,"PENDING"));
 if(!strcmp(state,"PENDING")||resume_refresh)state="WAIT";
 if(strcmp(previous,state)){
  if(!strcmp(state,"READY"))notify("Ready to play. No pending sync.");
  else if(!strcmp(state,"BLOCKED"))notify("Sync blocked. Check NAS dashboard.");
  else if(!strcmp(state,"PAUSED"))notify("Sync paused. Backups retained.");
  else notify("Sync not ready. Check NAS dashboard.");
  snprintf(previous,sizeof(previous),"%s",state);
 }
 report(state);free(r);return resume_refresh;
}
static bool scan_all(void){
 char root[256];snprintf(root,sizeof(root),"/user/home/%08x/savedata_prospero",(unsigned)TARGET_UID);
 DIR *d=opendir(root);if(!d)return false;
 char titles[512][10];size_t n=0;bool ok=true;
 for(;;){errno=0;struct dirent *e=readdir(d);if(!e){if(errno)ok=false;break;}if(!valid_title(e->d_name)||strncmp(e->d_name,"PPSA",4)||!strcmp(e->d_name,"PPSA93339"))continue;if(n>=511){ok=false;break;}strcpy(titles[n++],e->d_name);}
 closedir(d);char z[256];struct stat st;if(root_path(z,TARGET_UID,"PPSA93339")&&!lstat(z,&st)&&S_ISDIR(st.st_mode))strcpy(titles[n++],"PPSA93339");
 for(size_t i=0;i<n;i++){if(!quiet_check(TARGET_UID,0,titles[i],true,mono()+3))return false;if(!run_title(titles[i],false))ok=false;}
 return ok;
}
int main(void){
 if(mkdir(BASE,0700)&&errno!=EEXIST){notify("Cannot create sync directory.");return 1;}
 struct stat st;if(lstat(BASE,&st)||!S_ISDIR(st.st_mode))return 1;
 int lock=open(BASE "/lock",O_RDWR|O_CREAT|O_NOFOLLOW,0600);
 if(lock<0||flock(lock,LOCK_EX|LOCK_NB)){if(lock>=0)close(lock);notify("Sync already running or lock unavailable.");return 1;}
 int log=open(log_path,O_WRONLY|O_CREAT|O_APPEND|O_NOFOLLOW,0600);
 if(log<0||dup2(log,STDOUT_FILENO)<0){if(log>=0)close(log);close(lock);return 1;}
 if(log!=STDOUT_FILENO)close(log);
 setvbuf(stdout,NULL,_IOLBF,0);
 signal(SIGPIPE,SIG_IGN);signal(SIGINT,stop);signal(SIGTERM,stop);
 puts("SAVEPROBE 1.3.4 public preview; no startup hooks");
 if(sceUserServiceInitialize(NULL)!=0||foreground()!=TARGET_UID){notify("Unexpected foreground user. Sync stopped.");close(lock);return 1;}
 if(!lstat(MARKER,&st)||errno!=ENOENT){
  (void)recover_zelda_marker;notify("Unresolved earlier transfer. Sync stopped.");close(lock);return 1;
 }
 notify("Save sync started. Waiting for safe idle.");
 double idle=-1,last_tick=-1,next_scan=0,next_work=0,next_pending=0,next_heartbeat=0,next_discover=0;char pending[10]={0};
 bool refresh=true, initial_scan=true;
 struct tracker track={0};
 while(!stopped){
  if(foreground()!=TARGET_UID){puts("FOREGROUND_USER_CHANGED");break;}
  if(!lstat(MARKER,&st)||errno!=ENOENT){puts("UNRESOLVED_TRANSFER_STOP");break;}
  double now=mono();if(now<0)break;if(last_tick>=0&&now-last_tick>10){idle=-1;refresh=true;initial_scan=true;next_scan=0;previous[0]=0;}last_tick=now;
  int app;char title[32];enum lnc_result lnc=get_lnc(&app,title);
  int watch=lnc==LNC_TITLE?app:track.app;struct proc_result pr=query_processes(watch,lnc==LNC_TITLE?title:track.title);
  bool good=proc_ok(pr),quiet=lnc==LNC_EMPTY_CANDIDATE&&good&&!pr.matching&&!pr.game_titles;
  enum event ev=observe(&track,lnc,app,title,good,pr.matching>0,pr.game_titles>0);
  if(ev==EV_START||ev==EV_SWITCH){previous[0]=0;report("PLAYING");printf("GAME_START %s\n",title);if(ev==EV_SWITCH)next_scan=0;}
  if(ev==EV_CLOSE_CANDIDATE){report("SETTLING");if(*pending&&strcmp(pending,track.title))next_scan=0;strcpy(pending,track.title);next_pending=0;printf("GAME_CLOSE_CANDIDATE %s\n",pending);}
  if(!quiet)idle=-1;else if(idle<0)idle=now;
  if(!quiet&&now>=next_heartbeat){report(lnc==LNC_TITLE?"PLAYING":"WAIT");next_heartbeat=mono()+15;}
  if(quiet&&idle>=0&&now-idle<SETTLE_SECONDS&&now>=next_heartbeat){report("SETTLING");next_heartbeat=mono()+15;}
  if(quiet&&idle>=0&&now-idle>=SETTLE_SECONDS){
   bool pending_ok=true;
   if(*pending&&(strncmp(pending,"PPSA",4)||!strcmp(pending,"PPSA93339"))){puts("UNSUPPORTED_TITLE_NOT_BACKED_UP");pending[0]=0;}
   if(*pending){
    if(now>=next_pending){
     report("BACKUP");notify("Backing up closed game.");
     if(run_title(pending,false)){notify("Game backup verified on NAS.");pending[0]=0;}
     else{next_pending=mono()+30;pending_ok=false;}
    }else pending_ok=false;
   }
   if(refresh&&pending_ok&&now>=next_work){
    report("CHECKING");
    refresh=!refresh_enrolled();
    if(refresh)next_work=mono()+15;
   }
   if(!lstat(MARKER,&st)||errno!=ENOENT)break;
   if(!refresh&&pending_ok&&now>=next_discover){
    next_discover=mono()+30;
    if(!refresh_list("/v2/discover"))puts("FIRST_SAVE_DISCOVERY_DEFERRED");
   }
   if(now>=next_work&&pending_ok&&!refresh){
    bool ok=service_work();
    if(!lstat(MARKER,&st)||errno!=ENOENT)break;
    if(assessment(ok)){refresh=true;next_work=mono();}else next_work=mono()+(ok?5:15);
    if(initial_scan&&ok){initial_scan=false;next_scan=mono()+20;}
   }else if((refresh||!pending_ok)&&now>=next_heartbeat){assessment(false);next_heartbeat=mono()+15;}
   if(!refresh&&!initial_scan&&pending_ok&&now>=next_scan){
    // Full discovery is read-only on the console. It no longer delays the ready notification.
    bool ok=scan_all();next_scan=mono()+(ok?600:30);
    if(ok)puts("BACKGROUND_DISCOVERY_COMPLETE");
   }
  }
  last_tick=mono();
  struct timespec delay={INTERVAL,0};while(!stopped&&nanosleep(&delay,&delay)&&errno==EINTR){}
 }
 report("STOPPED");puts("SAVEPROBE STOPPED");close(lock);return 0;
}
