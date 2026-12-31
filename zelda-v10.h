/* SPDX-License-Identifier: GPL-3.0-or-later
 * Explicit opt-in Zelda progress only. No mounts or database modifications.
 * Stage all files and retain verified NAS recovery before any write.
 * Never remove an existing save or auto-retry a partial transaction.
 */
#include "zelda-plan-v10.h"
static bool dir_sync(const char *path){
 int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(fd<0)return false;
 bool ok=fsync(fd)==0; if(close(fd))ok=false;return ok;
}
static bool absent(const char *path){
 struct stat st;return lstat(path,&st)!=0&&errno==ENOENT;
}
static bool zmatch(const struct snapshot *before,const struct planned *p,size_t n,bool initial,double deadline){
 struct snapshot *s=take_snapshot(TARGET_UID,active_title,0,deadline);if(!s)return false;
 size_t added=0,removed=0;
 for(size_t j=0;j<n;j++)if(p[j].t.renamed){if(p[j].t.local)removed++;else if(p[j].idx==before->count)added++;}
 bool ok=removed<=before->count&&s->count==before->count+added-removed;
 for(size_t i=0;i<s->count&&ok;i++){
  const struct entry *b=&s->entries[i];size_t idx=find_entry(before,b->name);
  const struct planned *q=NULL;
  for(size_t j=0;j<n;j++)if(!strcmp(p[j].name,b->name)&&p[j].t.renamed){q=&p[j];break;}
  char actual[65],expected[65];sha_hex(b->digest,actual);
  if(q){
   if(q->t.local){ok=false;break;}
   const struct stat *st=&q->t.temp_stat;
   ok=!strcmp(actual,q->sha)&&(uint64_t)b->st.st_size==q->size&&regular_safe(&b->st)&&
      b->st.st_mode==st->st_mode&&b->st.st_uid==st->st_uid&&b->st.st_gid==st->st_gid;
  }else if(idx<before->count){
   const struct entry *a=&before->entries[idx];sha_hex(a->digest,expected);
   ok=!strcmp(actual,expected)&&same_stat(&a->st,&b->st);
  }else ok=false;
 }
 if(initial&&(added||removed))ok=false;
 free(s);return ok&&ready(deadline);
}
static bool ztemplate(const struct snapshot *before,const char *root,const char *name,struct stat *file,struct stat *dir){
 const char *leaf=strchr(name,'/')+1;
 for(size_t i=0;i<before->count;i++){
  const struct entry *e=&before->entries[i];
  if(!zslot_name(e->name)||strcmp(strchr(e->name,'/')+1,leaf)||!regular_safe(&e->st))continue;
  char parent[512];if(!zdir_path(parent,root,e->name)||lstat(parent,dir)||!directory_safe(dir))continue;
  *file=e->st;return true;
 }return false;
}
/* Refuse to move a directory containing anything beyond the verified pair,
 * including invisible/unrecognized non-save files or subdirectories. */
static bool pair_directory(const char *parent){
 DIR *d=opendir(parent);if(!d)return false;unsigned mask=0;bool ok=true;
 for(;;){errno=0;struct dirent *e=readdir(d);if(!e){if(errno)ok=false;break;}
  if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
  unsigned bit=!strcmp(e->d_name,"caption.sav")?1:!strcmp(e->d_name,"progress.sav")?2:0;
  char path[512];struct stat st;
  if(!bit||(mask&bit)||!make_path(path,parent,e->d_name)||lstat(path,&st)||!regular_safe(&st)){ok=false;break;}mask|=bit;
 }
 closedir(d);return ok&&mask==3;
}
#include "zelda-publish-v132.h"
#include "zelda-owner-v134.h"
static bool zrestore(const char *title,struct snapshot *before,char *plan){
 strcpy(active_title,title);double deadline=mono()+240;
 char id[33]={0},path[128],root[256],stage[256]={0};
 struct planned *p=calloc(MAX_ENTRIES,sizeof(*p));
 struct stat *dirs=calloc(MAX_ENTRIES,sizeof(*dirs));
 struct stat *pubdirs=calloc(MAX_ENTRIES,sizeof(*pubdirs));
 bool *created=calloc(MAX_ENTRIES,sizeof(*created));
 bool scratch_clean=true;
 size_t n=0,installed=0;int status=0;bool success=false,marked=false,authorized=false;
 if(!p||!dirs||!pubdirs||!created||!parse_zplan(plan,before,p,&n,id)||before->missing||!ready(deadline)||!root_path(root,TARGET_UID,title))goto done;
 struct stat rt,stagedir;if(lstat(root,&rt)||!directory_safe(&rt))goto done;
 if(!persist_marker(id))goto done;
 marked=true;
 int sl=snprintf(stage,sizeof(stage),BASE "/job-%s",id);if(sl<0||(size_t)sl>=sizeof(stage)||mkdir(stage,0700)||lstat(stage,&stagedir)||!directory_safe(&stagedir))goto done;
 printf("ZELDA_DEV root=%llu staging=%llu euid=%u\n",(unsigned long long)rt.st_dev,(unsigned long long)stagedir.st_dev,(unsigned)geteuid());
 notify("Zelda sync incoming. Keep games closed.");
 for(size_t i=0;i<n;i++){
  struct planned *q=&p[i];struct task *t=&q->t;char sub[64],parent[512];
  if(!zdir_path(parent,root,q->name)||!make_path(t->live,root,q->name))goto done;
  snprintf(sub,sizeof(sub),"source-%zu",i);if(!make_path(t->source,stage,sub))goto done;
  snprintf(sub,sizeof(sub),"candidate-%zu",i);if(!make_path(t->candidate,stage,sub))goto done;
  snprintf(sub,sizeof(sub),"original-%zu",i);if(!make_path(t->original,stage,sub))goto done;
  struct stat perm;
  if(q->idx<before->count){
   const struct entry *e=&before->entries[q->idx];perm=e->st;
   if(lstat(parent,&dirs[i])||!directory_safe(&dirs[i])||!statmatches(t->live,&e->st)||
      !copynew(t->live,t->original,(uint64_t)e->st.st_size,q->oldsha,NULL,NULL,deadline))goto done;
  }else{
   if(!absent(parent)||!ztemplate(before,root,q->name,&perm,&dirs[i]))goto done;
  }
  if(t->local){
   if(!pair_directory(parent))goto done;
   if(rt.st_uid!=0){puts("ZELDA_OWNER_DELETE_UNSUPPORTED; no writes authorized");goto done;}
   /* The previous safe quarantine method is retained only on a common FS. */
   if(dirs[i].st_dev!=stagedir.st_dev){printf("ZELDA_QUARANTINE_CROSS_DEVICE %s; no writes authorized\n",q->name);goto done;}
  }else{
   if(!download(id,q,deadline)||!copynew(t->source,t->candidate,q->size,q->sha,&perm,NULL,deadline))goto done;
   const char *pubparent=q->idx==before->count?root:parent;
   struct stat pp;
   if(lstat(pubparent,&pp)||!directory_safe(&pp)||!zpub_path(t->temp,pubparent,id,i)||!absent(t->temp))goto done;
   pubdirs[i]=pp;
   printf("ZELDA_LOCAL_STAGE %s dev=%llu owner=%u group=%u mode=%o\n",q->name,(unsigned long long)pp.st_dev,(unsigned)pp.st_uid,(unsigned)pp.st_gid,(unsigned)(pp.st_mode&0777));
   char probe_a[512],probe_b[512],leaf[96];
   snprintf(leaf,sizeof(leaf),".sp134-%s-%zu-a.probe",id,i);
   if(!make_path(probe_a,pubparent,leaf))goto done;
   snprintf(leaf,sizeof(leaf),".sp134-%s-%zu-b.probe",id,i);
   if(!make_path(probe_b,pubparent,leaf)||!zowner_probe(pubparent,&pp,probe_a,probe_b,q->idx==before->count,&scratch_clean,deadline))goto done;
   if(q->idx==before->count&&(dirs[i].st_uid!=pp.st_uid||dirs[i].st_gid!=pp.st_gid||dirs[i].st_dev!=pp.st_dev))goto done;
   if(!zowner_copy(t->candidate,t->temp,pubparent,&pp,q->size,q->sha,&perm,&t->temp_stat,&created[i],deadline)){
    printf("ZELDA_LOCAL_STAGE_FAILED %s; no writes authorized\n",q->name);goto done;
   }
   t->temp_valid=true;
   if(t->temp_stat.st_dev!=pp.st_dev||!dir_sync(pubparent)){printf("ZELDA_LOCAL_STAGE_VERIFY_FAILED %s errno=%d\n",q->name,errno);goto done;}
  }
 }
 if(!dir_sync(stage)||!zmatch(before,p,n,true,deadline))goto done;
 char *body=malloc(128+n*340);if(!body)goto done;
 size_t pos=(size_t)snprintf(body,128+n*340,"-\n");
 for(size_t i=0;i<n;i++)pos+=(size_t)snprintf(body+pos,128+n*340-pos,"%s\t%s\n",p[i].name,p[i].sha);
 snprintf(path,sizeof(path),"/v1/ready/%s",id);
 char *reply=request("POST",path,body,&status,deadline);free(body);
 bool allowed=reply&&status==200;free(reply);authorized=allowed;
 if(!allowed||!ready(deadline)||!zmatch(before,p,n,true,deadline))goto done;
 for(size_t i=0;i<n;i++){
  struct planned *q=&p[i];struct task *t=&q->t;char parent[512];struct stat st;
  if(!ready(deadline)||!zdir_path(parent,root,q->name))goto done;
  if(t->local){
   if(t->renamed)continue; // the other member of the pair was moved with it
   size_t peer=n;
   for(size_t j=0;j<n;j++)if(j!=i&&p[j].t.local){
    char prev[512];if(zdir_path(prev,root,p[j].name)&&!strcmp(prev,parent)){peer=j;break;}
   }
   char dst[512],sub[64];const char *slash=strrchr(parent,'/');
   if(peer==n||!slash||snprintf(sub,sizeof(sub),"quarantine-%s",slash+1)>=(int)sizeof(sub)||
     !make_path(dst,stage,sub)||!absent(dst)||!pair_directory(parent)||
     lstat(parent,&st)||!directory_safe(&st)||st.st_dev!=dirs[i].st_dev||st.st_ino!=dirs[i].st_ino||
     !statmatches(t->live,&before->entries[q->idx].st)||!statmatches(p[peer].t.live,&before->entries[p[peer].idx].st))goto done;
   printf("ZELDA_QUARANTINE_INTENT %s -> %s\n",parent,dst);
   if(!zpub_rename(parent,dst,q->name,deadline))goto done;
   installed++;t->renamed=true;p[peer].t.renamed=true;
   if(!dir_sync(root)||!dir_sync(stage)||!absent(parent)||!pair_directory(dst))goto done;
   char file[512];
   if(!make_path(file,dst,strchr(q->name,'/')+1)||!digest_path(file,q->size,q->oldsha,NULL,-1,NULL,deadline)||
      !make_path(file,dst,strchr(p[peer].name,'/')+1)||!digest_path(file,p[peer].size,p[peer].oldsha,NULL,-1,NULL,deadline))goto done;
   continue;
  }
  if(!t->temp_valid||!statmatches(t->temp,&t->temp_stat)){printf("ZELDA_TEMP_CHANGED %s\n",q->name);goto done;}
  if(q->idx==before->count){
   if(absent(parent)){
    // Only create an absent slot directory; never replace any existing directory.
    printf("ZELDA_NEW_DIR_INTENT %s\n",parent);
    if(!zpub_guard("mkdir",q->name,deadline))goto done;
    if(!zowner_op(ZMKDIR,root,&rt,parent,NULL,0700,deadline))goto done;
    installed++; // Any partial directory creation is an interrupted job.
    if(lstat(parent,&st)||!directory_safe(&st))goto done;
    if(st.st_uid!=dirs[i].st_uid||st.st_gid!=dirs[i].st_gid)goto done;
    if(!zowner_chmod_new(root,&rt,parent,&st,dirs[i].st_mode&0777,deadline)||!dir_sync(root))goto done;
   }else{
    // Existing directory must be ours, created for the first file of this same slot.
    bool ours=false;
    for(size_t j=0;j<i;j++){
     char prev[512];if(p[j].idx==before->count&&p[j].t.renamed&&zdir_path(prev,root,p[j].name)&&!strcmp(prev,parent))ours=true;
    }
    if(!ours)goto done;
   }
   if(lstat(parent,&st)||!directory_safe(&st)||st.st_uid!=dirs[i].st_uid||st.st_gid!=dirs[i].st_gid||(st.st_mode&0777)!=(dirs[i].st_mode&0777)||!absent(t->live))goto done;
   printf("ZELDA_ADD_INTENT %s\n",q->name);
   // link() is an atomic no-clobber publication. Unsupported filesystem => block.
   if(st.st_dev!=t->temp_stat.st_dev){printf("ZELDA_ADD_CROSS_DEVICE %s\n",q->name);goto done;}
   if(!zpub_guard("link",q->name,deadline))goto done;
   if(!zowner_op(ZLINK,parent,&st,t->temp,t->live,0,deadline))goto done;
   installed++;t->renamed=true;
   if(!zowner_op(ZUNLINK,root,&rt,t->temp,NULL,0,deadline))goto done;
   t->temp_valid=false;
   if(!dir_sync(root))goto done;
  }else{
   if(lstat(parent,&st)||!directory_safe(&st)||st.st_dev!=dirs[i].st_dev||st.st_ino!=dirs[i].st_ino||
      !statmatches(t->live,&before->entries[q->idx].st))goto done;
   if(!strcmp(q->sha,q->oldsha)){
    if(!zowner_op(ZUNLINK,parent,&dirs[i],t->temp,NULL,0,deadline)||!dir_sync(parent))goto done;
    t->temp_valid=false;continue;
   }
   printf("ZELDA_REPLACE_INTENT %s\n",q->name);
   if(st.st_dev!=t->temp_stat.st_dev){printf("ZELDA_REPLACE_CROSS_DEVICE %s\n",q->name);goto done;}
   if(!zpub_guard("rename",q->name,deadline)||!zowner_op(ZRENAME,parent,&dirs[i],t->temp,t->live,0,deadline))goto done;
   installed++;t->renamed=true;t->temp_valid=false;
  }
  if(!dir_sync(parent)||!dir_sync(stage)||!digest_path(t->live,q->size,q->sha,NULL,-1,NULL,deadline)){
   printf("ZELDA_POST_WRITE_VERIFY_FAILED %s errno=%d\n",q->name,errno);goto done;
  }
 }
 if(!zmatch(before,p,n,false,deadline)||!ready(deadline)||!log_sync())goto done;
 struct snapshot *after=take_snapshot(TARGET_UID,title,0,deadline);char *final=NULL;
 if(after){fill_meta(after);final=manifest_upload(after,deadline);free(after);}
 snprintf(path,sizeof(path),"/v1/complete/%s",id);reply=final?request("POST",path,final,&status,deadline):NULL;free(final);
 success=reply&&status==200;free(reply);
 if(success&&!clear_marker())success=false;
 done:;
 bool cancelled=false,clean=scratch_clean;
 // Clean only the exact verified temporary copies; never touch a live .sav.
 for(size_t i=0;p&&i<n;i++){
  struct task *t=&p[i].t;
  if(!*t->temp)continue;
  if(created&&created[i]&&ready(mono()+3)&&zowner_inode(t->temp,&t->temp_stat)){
   char parent[512];strcpy(parent,t->temp);*strrchr(parent,'/')=0;
   if(!zowner_op(ZUNLINK,parent,&pubdirs[i],t->temp,NULL,0,mono()+3)||!dir_sync(parent))clean=false;
  }
  if(!absent(t->temp))clean=false;
 }
 if(!success&&clean&&!authorized&&*id&&!installed)cancelled=cancel_preparation(id,marked,mono()+90);
 if(!success&&!cancelled&&*id){snprintf(path,sizeof(path),"/v1/fail/%s",id);char *r=request("POST",path,"",&status,mono()+15);free(r);}
 if(success){
  for(size_t i=0;i<n;i++){unlink(p[i].t.source);unlink(p[i].t.original);unlink(p[i].t.candidate);}
  bool quarantined=false;
  for(size_t i=0;i<n;i++)if(p[i].t.local)quarantined=true;
  if(quarantined)printf("ZELDA_QUARANTINE_RETAINED %s\n",stage);else rmdir(stage);
  notify("Zelda synchronized. Checking remaining work.");
 }else if(!cancelled){printf("ZELDA_BLOCKED installed=%zu marker=%d\n",installed,marked);notify("Zelda sync blocked. Recovery retained.");}
 free(p);free(dirs);free(pubdirs);free(created);return success||cancelled;
}
