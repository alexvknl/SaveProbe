/* SPDX-License-Identifier: GPL-3.0-or-later
 * Mount a private disposable copy, never a live save. Native function ABI
 * documented by supplied Garlic code. Load lazily so protected GTA route does
 * not depend on availability of this library. No privilege/credential changes.
 */
#include <dlfcn.h>
#include "ppr-layout-v13.h"
#include "ppr-credentials-v131.h"
#include "ppr-key-v132.h"
static void ppr_context_fatal(void){
 puts("PPR_CONTEXT_RESTORE_FAILED; stop without network or live save writes");
 fflush(stdout);fsync(STDOUT_FILENO);_exit(1);
}
struct ppr_mount_opt {uint8_t reserved;char *budgetid;};
struct ppr_unmount_opt {uint8_t dummy;};
struct ppr_api {
 void *lib;
 int (*init)(struct ppr_mount_opt *);
 int (*mount)(struct ppr_mount_opt *,const char *,const char *,uint8_t *);
 int (*uinit)(struct ppr_unmount_opt *);
 int (*unmount)(struct ppr_unmount_opt *,const char *,int,int);
};
static bool ppr_load(struct ppr_api *a){
 a->lib=dlopen("libSceFsInternalForVsh.sprx",RTLD_NOW);
 if(!a->lib){puts("PPR_NATIVE_LIBRARY_UNAVAILABLE");return false;}
 a->init=dlsym(a->lib,"sceFsInitMountSaveDataOpt");a->mount=dlsym(a->lib,"sceFsMountSaveData");
 a->uinit=dlsym(a->lib,"sceFsInitUmountSaveDataOpt");a->unmount=dlsym(a->lib,"sceFsUmountSaveData");
 if(!a->init||!a->mount||!a->uinit||!a->unmount){puts("PPR_NATIVE_SYMBOL_UNAVAILABLE");return false;}
 return true;
}
static bool ppr_geometry(const char *file,uint64_t size){
 unsigned char *h=malloc(PPR_HEAD);int fd=open(file,O_RDONLY|O_NOFOLLOW);
 bool ok=h&&fd>=0&&pread(fd,h,PPR_HEAD,0)==PPR_HEAD&&ppr_header(h,PPR_HEAD,size);
 if(fd>=0)close(fd);
 free(h);return ok;
}
static void ppr_wipe(void *p,size_t n){volatile unsigned char *v=p;while(n--)*v++=0;}
static bool ppr_key(const char *file,uint8_t key[32]){
 unsigned char *b=calloc(1,256);int fd=open(file,O_RDONLY|O_NOFOLLOW);
 bool ok=false;
 if(!b)puts("PPR_KEY_BUFFER_FAILED");
 else if(fd<0)printf("PPR_KEY_IMAGE_OPEN_FAILED errno=%d\n",errno);
 else {
  errno=0;ssize_t n=pread(fd,b,96,0x800);int error=errno;
  ok=n==96&&!memcmp(b,"pfsSKKey",8);
  if(!ok)printf("PPR_KEY_HEADER_FAILED bytes=%zd errno=%d\n",n,error);
 }
 if(fd>=0)close(fd);
 if(ok){
  fd=open("/dev/pfsmgr",O_RDWR);
  if(fd<0){printf("PPR_KEY_DEVICE_OPEN_FAILED errno=%d\n",errno);ok=false;}
  else {
   errno=0;int rc=ioctl(fd,0xc0845302u,b);int error=errno;
   int closed=close(fd);uint32_t operation=le32(b+0x80);
   printf("PPR_KEY_IOCTL rc=%d errno=%d operation=0x%08x\n",rc,error,(unsigned)operation);
   int result=ppr_key_result(rc,error,closed,operation,b+0x60);
   ok=result!=0;
   if(ok)memcpy(key,b+0x60,32);
   if(result==2)puts("PPR_NATIVE_EMPTY_CANDIDATE; private mount will validate");
   if(!ok)puts("PPR_KEY_RESULT_REJECTED");
  }
 }
 if(b){ppr_wipe(b,256);free(b);}
 if(!ok)puts("PPR_NATIVE_KEY_UNAVAILABLE; no fallback");
 return ok;
}
static bool ppr_tree_walk(const char *root,const char *rel,struct sha256 *h,size_t *count,uint64_t *total,unsigned depth,double deadline){
 if(depth>12||!ready(deadline))return false;
 char path[512];if(*rel){if(!make_path(path,root,rel))return false;}else{if(strlen(root)>=sizeof(path))return false;strcpy(path,root);}
 struct dirent **names=NULL;int n=scandir(path,&names,NULL,alphasort);
 if(n<0)return false;
 bool ok=n<=4096;
 for(int i=0;i<n;i++){
  const char *name=names[i]->d_name;
  if(!ok||!strcmp(name,".")||!strcmp(name,".."))continue;
  char sub[400],full[512];int len=snprintf(sub,sizeof(sub),"%s%s%s",rel,*rel?"/":"",name);
  if(len<=0||len>=(int)sizeof(sub)||!make_path(full,root,sub)||++*count>8192||!validtime(deadline)){ok=false;continue;}
  struct stat st;if(lstat(full,&st)){ok=false;continue;}
  // Only the exact physical metadata file may differ. All other bytes, names,
  // and directory structure must match on remount.
  if(!strcmp(sub,"sce_sys/param.sfo")){if(!S_ISREG(st.st_mode)||st.st_nlink!=1)ok=false;continue;}
  unsigned char kind=S_ISDIR(st.st_mode)?'D':'F';sha_update(h,&kind,1);sha_update(h,sub,(size_t)len+1);
  if(S_ISDIR(st.st_mode)){ok=ppr_tree_walk(root,sub,h,count,total,depth+1,deadline);continue;}
  if(!S_ISREG(st.st_mode)||st.st_nlink!=1||st.st_size<0||(uint64_t)st.st_size>MAX_BYTES-*total){ok=false;continue;}
  *total+=(uint64_t)st.st_size;
  unsigned char sizebuf[8];set64(sizebuf,(uint64_t)st.st_size);sha_update(h,sizebuf,8);
  char digest[65];ok=digest_path(full,(uint64_t)st.st_size,NULL,digest,-1,NULL,deadline);
  if(ok)sha_update(h,digest,64);
 }
 for(int i=0;i<n;i++)free(names[i]);
 free(names);return ok;
}
static bool ppr_tree(const char *root,char out[65],double deadline){
 struct sha256 h;unsigned char d[32];size_t count=0;uint64_t total=0;sha_init(&h);
 if(!ppr_tree_walk(root,"",&h,&count,&total,0,deadline))return false;
 sha_final(&h,d);sha_hex(d,out);return true;
}
static bool ppr_read_sfo(const char *point,unsigned char *s,size_t *n){
 char p[512];if(!make_path(p,point,"sce_sys/param.sfo"))return false;
 int fd=open(p,O_RDONLY|O_NOFOLLOW);struct stat st;
 bool ok=fd>=0&&!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_nlink==1&&st.st_size>20&&st.st_size<=BLOB_BYTES;
 if(ok){*n=(size_t)st.st_size;ok=pread(fd,s,*n,0)==(ssize_t)*n;}
 if(fd>=0)close(fd);
 return ok;
}
static bool ppr_write_sfo(const char *point,const unsigned char *s,size_t n){
 char p[512];if(!make_path(p,point,"sce_sys/param.sfo"))return false;
 int fd=open(p,O_WRONLY|O_NOFOLLOW);struct stat st;
 bool ok=fd>=0&&!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_nlink==1&&st.st_size==(off_t)n&&write_all(fd,s,n)&&!fsync(fd);
 if(fd>=0&&close(fd))ok=false;
 return ok;
}
/* Extra non-secret evidence if the next independent validation fails. */
static void ppr_profile_diagnostic(const unsigned char *s,size_t n,uint64_t size){
 struct field b={0},z={0};
 bool bv=fields(s,n,"SAVEDATA_BLOCKS",&b)&&b.found&&(b.len==4||b.len==8);
 bool zv=fields(s,n,"SYSTEM_BLOCKS",&z)&&z.found&&(z.len==4||z.len==8);
 printf("PPR_PROFILE format_ppr=%d bytes=%zu allocation_blocks=%llu save_blocks_valid=%d save_blocks=%llu system_blocks_valid=%d system_blocks=%llu\n",
   ppr_text(s,n,"FORMAT","ppr"),n,(unsigned long long)(size/65536),bv,
   bv?(unsigned long long)(b.len==4?le32(s+b.offset):le64(s+b.offset)):0ull,zv,
   zv?(unsigned long long)(z.len==4?le32(s+z.offset):le64(s+z.offset)):0ull);
}
static void ppr_identity_diagnostic(const unsigned char *s,size_t n,const char *slot,uint64_t aid,uint32_t uid){
 struct owner o={0};bool found=owner_fields(s,n,&o);
 printf("PPR_IDENTITY title_match=%d slot_match=%d owner_fields=%d account_match=%d user_match=%d\n",
  ppr_text(s,n,"TITLE_ID",EXPECTED_TITLE),!strncmp(slot,"sdimg_",6)&&ppr_text(s,n,"SAVEDATA_DIRECTORY",slot+6),found,found&&o.aid_value==aid,found&&o.uid_value==uid);
}
// action 0: verify target identity only; 1: patch source copy; 2: remount and verify exact expected bytes.
static bool ppr_pass(struct ppr_api *api,const char *file,const char *point,const struct source_entry *e,
                     unsigned char *sfo,size_t *n,char tree[65],int action,bool *uncertain,double deadline){
 printf("PPR_PASS %s action=%d\n",e->name,action);
 if(!ready(deadline)||!ppr_geometry(file,e->size)||mkdir(point,0700)){puts("PPR_PASS_PRECHECK_FAILED");return false;}
 struct ppr_credentials context;
 int context_rc=ppr_cred_enter(&context);
 if(context_rc<0)ppr_context_fatal();
 if(!context_rc){if(rmdir(point))*uncertain=true;return false;}
 uint8_t key[32]={0};
 bool ok=ppr_key(file,key);struct ppr_mount_opt m={0};int handle=-1;
 if(ok){errno=0;int rc=api->init(&m);printf("PPR_MOUNT_INIT rc=%d errno=%d\n",rc,errno);ok=rc>=0;}
 if(ok&&ready(deadline)){
  m.budgetid="system";errno=0;handle=api->mount(&m,file,point,key);
  printf("PPR_MOUNT rc=%d errno=%d\n",handle,errno);ok=handle>=0;
 }else ok=false;
 ppr_wipe(key,sizeof(key));
 if(!ok){
  puts("PPR_MOUNT_BLOCKED");
  if(!ppr_cred_leave(&context))ppr_context_fatal();
  if(rmdir(point))*uncertain=true;
  return false;
 }
 unsigned char *actual=malloc(BLOB_BYTES);size_t got=0;char digest[65]={0};
 ok=actual&&ready(deadline)&&ppr_read_sfo(point,actual,&got);
 if(!ok)puts("PPR_PHYSICAL_SFO_READ_FAILED");
 if(ok&&!ppr_sfo(actual,got,e->size)){puts("PPR_PHYSICAL_SFO_PROFILE_BLOCKED");ppr_profile_diagnostic(actual,got,e->size);ok=false;}
 if(ok&&!ppr_identity(actual,got,EXPECTED_TITLE,e->name,action==1?SOURCE_AID:TARGET_AID,action==1?SOURCE_UID:TARGET_UID)){puts("PPR_PHYSICAL_SFO_IDENTITY_BLOCKED");ppr_identity_diagnostic(actual,got,e->name,action==1?SOURCE_AID:TARGET_AID,action==1?SOURCE_UID:TARGET_UID);ok=false;}
 if(ok&&action!=0){ok=ppr_tree(point,digest,deadline);if(!ok)puts("PPR_CONTENT_TREE_BLOCKED");}
 if(ok&&action==1){
  ok=resign_owner(actual,got,SOURCE_AID,SOURCE_UID,TARGET_AID,TARGET_UID)&&ready(deadline)&&ppr_write_sfo(point,actual,got);
  if(ok){memcpy(sfo,actual,got);*n=got;strcpy(tree,digest);}
  else puts("PPR_STAGED_SFO_EDIT_FAILED");
 }else if(ok&&action==2){ok=got==*n&&!memcmp(sfo,actual,got)&&!strcmp(tree,digest);if(!ok)puts("PPR_REMOUNT_CONTENT_MISMATCH");}
 free(actual);
 struct ppr_unmount_opt u={0};
 errno=0;int rc=api->uinit(&u);printf("PPR_UNMOUNT_INIT rc=%d errno=%d\n",rc,errno);
 if(rc>=0){errno=0;rc=api->unmount(&u,point,0,0);printf("PPR_UNMOUNT rc=%d errno=%d\n",rc,errno);}
 if(!ppr_cred_leave(&context))ppr_context_fatal();
 if(rc<0){puts("PPR_UNMOUNT_UNCERTAIN; stop agent");*uncertain=true;return false;}
 if(rmdir(point)){*uncertain=true;return false;}
 return ok&&ready(deadline);
}
static bool ppr_stage(struct task *t,const struct source_entry *e,const char *stage,
                      char tree[65],char sfo_sha[65],bool *uncertain,double deadline){
 if(!ppr_geometry(t->source,e->size)||!ppr_geometry(t->original,e->size))return false;
 char point[512],targetcopy[512],name[300];int len=snprintf(name,sizeof(name),"ppr-check-%s",e->name);
 if(len<0||len>=(int)sizeof(name)||!make_path(targetcopy,stage,name)||!make_path(point,stage,"ppr-mount"))return false;
 struct ppr_api api={0};bool ok=ppr_load(&api);unsigned char *sfo=malloc(BLOB_BYTES);size_t n=0;
 ok=ok&&sfo&&ready(deadline)&&copynew(t->source,t->candidate,e->size,e->sha,NULL,NULL,deadline);
 if(ok&&!t->local)ok=copynew(t->original,targetcopy,e->size,t->origsha,NULL,NULL,deadline)&&
                     ppr_pass(&api,targetcopy,point,e,sfo,&n,tree,0,uncertain,deadline);
 if(ok)ok=ppr_pass(&api,t->candidate,point,e,sfo,&n,tree,1,uncertain,deadline)&&
           ppr_pass(&api,t->candidate,point,e,sfo,&n,tree,2,uncertain,deadline);
 if(ok){struct sha256 h;unsigned char d[32];sha_init(&h);sha_update(&h,sfo,n);sha_final(&h,d);sha_hex(d,sfo_sha);}
 free(sfo);
 if(api.lib&&!*uncertain)dlclose(api.lib);
 if(!ok)return false;
 int fd=open(t->candidate,O_RDWR|O_NOFOLLOW);if(fd<0)return false;
 ok=!fsync(fd);if(close(fd))ok=false;
 if(ok)ok=ppr_geometry(t->candidate,e->size)&&digest_path(t->source,e->size,e->sha,NULL,-1,NULL,deadline)&&
    digest_path(t->original,e->size,t->origsha,NULL,-1,NULL,deadline)&&digest_path(t->candidate,e->size,NULL,t->newsha,-1,NULL,deadline)&&strcmp(t->newsha,e->sha);
 if(ok){if(!t->local&&unlink(targetcopy))return false;printf("PPR_STAGED_AND_REMOUNT_VERIFIED %s %s\n",e->name,t->newsha);}
 return ok;
}
