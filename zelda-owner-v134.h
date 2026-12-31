/* SPDX-License-Identifier: GPL-3.0-or-later
 * Local Zelda filesystem operations only. Use the existing directory owner
 * with the normal POSIX effective-UID API. No credential structure edits,
 * capability changes, chmod of existing paths, or access-control fallback.
 */
/*
 * The supplied PS5 SDK declares getresuid but has no corresponding link
 * export in its libkernel stubs. Query the standard read-only getresuid
 * syscall using the SDK syscall number and FreeBSD x86-64 error convention.
 * If unavailable or inconsistent, do not change the process's credentials.
 * The only credential-changing call remains the ordinary seteuid API.
 */
#ifndef SP_ZOWNER_TEST
#include <sys/syscall.h>
static int zowner_getresuid(uid_t *r,uid_t *e,uid_t *saved){
#if defined(__x86_64__) && defined(SYS_getresuid)
 long result=SYS_getresuid;
 unsigned char failed;
 __asm__ volatile("syscall\n\tsetc %1"
   : "+a"(result), "=qm"(failed)
   : "D"(r), "S"(e), "d"(saved)
   : "rcx", "r11", "cc", "memory");
 if(failed){errno=(int)result;return -1;}
 if(result!=0){errno=EIO;return -1;}
 return 0;
#else
 (void)r;(void)e;(void)saved;errno=ENOSYS;return -1;
#endif
}
#endif
struct zowner {uid_t ruid,euid,suid;gid_t rgid,egid;uint64_t auth;uint8_t caps[16];};
static bool zowner_uid_read(uid_t *r,uid_t *e,uid_t *saved){
 *r=*e=*saved=(uid_t)-1;
 if(zowner_getresuid(r,e,saved)){
  printf("ZELDA_OWNER_SAVED_UID_READ_FAILED errno=%d\n",errno);return false;
 }
 if(*r!=getuid()||*e!=geteuid()||*saved==(uid_t)-1){
  puts("ZELDA_OWNER_SAVED_UID_INCONSISTENT");return false;
 }
 return true;
}
static bool zowner_same(const struct zowner *x){
 uid_t r,e,s;
 if(!zowner_uid_read(&r,&e,&s)||r!=x->ruid||e!=x->euid||s!=x->suid||
    getgid()!=x->rgid||getegid()!=x->egid)return false;
 uint8_t caps[16];
 return kernel_get_ucred_authid(getpid())==x->auth&&
        kernel_get_ucred_caps(getpid(),caps)==0&&!memcmp(caps,x->caps,sizeof(caps));
}
static void zowner_leave(const struct zowner *x){
 if(geteuid()!=x->euid&&seteuid(x->euid))printf("ZELDA_OWNER_RESTORE_REPORTED_ERROR errno=%d\n",errno);
 if(!zowner_same(x)){
  puts("ZELDA_OWNER_RESTORE_FAILED; local marker retained; terminating agent");
  log_sync();_exit(1);
 }
}
/* Limit the new route to the observed Zelda context: effective root, real
 * UID 0 or 1, effective GID 0 or 1, existing parent owned by UID 0/1 and
 * GID 0. No group or other credential changes. Require a verified real or
 * saved root UID before temporarily dropping effective root. */
static bool zowner_enter(const struct stat *parent,struct zowner *x){
 memset(x,0,sizeof(*x));x->ruid=getuid();x->euid=geteuid();x->rgid=getgid();x->egid=getegid();
 if(!directory_safe(parent)||(x->ruid!=0&&x->ruid!=1)||x->euid!=0||
    (x->egid!=0&&x->egid!=1)||parent->st_gid!=0||
    (parent->st_uid!=0&&parent->st_uid!=1)){
  printf("ZELDA_OWNER_CONTEXT_UNSUPPORTED ruid=%u euid=%u egid=%u owner=%u group=%u\n",(unsigned)x->ruid,(unsigned)x->euid,(unsigned)x->egid,(unsigned)parent->st_uid,(unsigned)parent->st_gid);return false;
 }
 uid_t r,e;
 if(!zowner_uid_read(&r,&e,&x->suid)||r!=x->ruid||e!=x->euid)return false;
 printf("ZELDA_OWNER_CONTEXT ruid=%u euid=%u suid=%u rgid=%u egid=%u owner=%u group=%u\n",
  (unsigned)x->ruid,(unsigned)x->euid,(unsigned)x->suid,(unsigned)x->rgid,(unsigned)x->egid,(unsigned)parent->st_uid,(unsigned)parent->st_gid);
 if(parent->st_uid!=x->euid&&x->ruid!=x->euid&&x->suid!=x->euid){
  puts("ZELDA_OWNER_NO_RESTORE_UID; no switch attempted");return false;
 }
 x->auth=kernel_get_ucred_authid(getpid());
 if(!x->auth||kernel_get_ucred_caps(getpid(),x->caps)!=0){
  puts("ZELDA_OWNER_CONTEXT_READ_FAILED; no switch attempted");return false;
 }
 if(parent->st_uid!=x->euid){
  int rc=seteuid(parent->st_uid),err=errno;
  if(rc||geteuid()!=parent->st_uid||getuid()!=x->ruid||getgid()!=x->rgid||getegid()!=x->egid){
   printf("ZELDA_OWNER_SWITCH_FAILED rc=%d errno=%d\n",rc,err);
   zowner_leave(x);return false;
  }
 }
 return true;
}
static bool zowner_parent(const char *path,const struct stat *expected,struct zowner *x){
 struct stat st;
 if(lstat(path,&st)||!directory_safe(&st)||st.st_dev!=expected->st_dev||
    st.st_ino!=expected->st_ino||st.st_uid!=expected->st_uid||
    st.st_gid!=expected->st_gid||st.st_mode!=expected->st_mode)return false;
 return zowner_enter(&st,x);
}
static bool zowner_inode(const char *path,const struct stat *expected){
 struct stat st;
 return !lstat(path,&st)&&S_ISREG(st.st_mode)&&st.st_dev==expected->st_dev&&st.st_ino==expected->st_ino;
}
/* Probe only scratch paths. Never unlink a path we did not create. */
static bool zowner_probe(const char *parent,const struct stat *pp,const char *a,const char *b,bool add,bool *clean,double deadline){
 if(!absent(a)||!absent(b)){*clean=false;return false;}
 if(!ready(deadline))return false;
 struct zowner x;if(!zowner_parent(parent,pp,&x))return false;
 zowner_leave(&x);
 puts("ZELDA_OWNER_ROUNDTRIP_OK; restored original context before write probe");
 if(!ready(deadline)||!zowner_parent(parent,pp,&x))return false;
 struct stat st,other,ds;bool known=false,known_b=false,moved=false,dir_created=false,linked=false,ok=false,touched=false;
 char child[512]={0};
 int fd=open(a,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
 if(fd>=0){
  touched=true;
  known=!fstat(fd,&st)&&regular_safe(&st);
  bool metadata=known&&st.st_uid==pp->st_uid&&st.st_gid==pp->st_gid;
  if(known&&!metadata)printf("ZELDA_OWNER_PROBE_METADATA_MISMATCH uid=%u gid=%u expected_uid=%u expected_gid=%u\n",(unsigned)st.st_uid,(unsigned)st.st_gid,(unsigned)pp->st_uid,(unsigned)pp->st_gid);
  ok=metadata&&validtime(deadline)&&write_all(fd,"probe",5)&&!fsync(fd);
  if(close(fd))ok=false;
 }else printf("ZELDA_OWNER_PROBE_OPEN_FAILED errno=%d\n",errno);
 // Test overwrite only between two scratch inodes created by this probe.
 if(ok){
  fd=open(b,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
  if(fd<0){printf("ZELDA_OWNER_PROBE_SECOND_OPEN_FAILED errno=%d\n",errno);ok=false;}
  else{
   known_b=!fstat(fd,&other)&&regular_safe(&other);
   bool metadata=known_b&&other.st_uid==pp->st_uid&&other.st_gid==pp->st_gid;
   if(known_b&&!metadata)printf("ZELDA_OWNER_PROBE_SECOND_METADATA_MISMATCH uid=%u gid=%u\n",(unsigned)other.st_uid,(unsigned)other.st_gid);
   ok=metadata&&write_all(fd,"old",3)&&!fsync(fd);
   if(close(fd))ok=false;
  }
 }
 if(ok){
  ok=zowner_inode(a,&st)&&zowner_inode(b,&other)&&!rename(a,b);
  if(!ok)printf("ZELDA_OWNER_PROBE_RENAME_FAILED errno=%d\n",errno);
  moved=ok;
 }
 // For a new slot also test directory creation and cross-directory
 // no-clobber publication, using scratch names only.
 if(ok&&add){
  if(!absent(a)||mkdir(a,0700)){printf("ZELDA_OWNER_PROBE_MKDIR_FAILED errno=%d\n",errno);ok=false;}
  else{
   dir_created=!lstat(a,&ds)&&directory_safe(&ds);
   bool metadata=dir_created&&ds.st_uid==pp->st_uid&&ds.st_gid==pp->st_gid;
   if(dir_created&&!metadata)printf("ZELDA_OWNER_PROBE_DIR_METADATA_MISMATCH uid=%u gid=%u\n",(unsigned)ds.st_uid,(unsigned)ds.st_gid);
   ok=metadata&&make_path(child,a,"file.probe")&&absent(child)&&!link(b,child);
   if(!ok)printf("ZELDA_OWNER_PROBE_LINK_FAILED errno=%d\n",errno);
   linked=ok;
  }
 }
 if(linked){if(!zowner_inode(child,&st)||unlink(child))ok=false;}
 if(dir_created){
  struct stat check;
  if(lstat(a,&check)||!directory_safe(&check)||check.st_dev!=ds.st_dev||check.st_ino!=ds.st_ino||rmdir(a))ok=false;
 }
 if(moved){if(!zowner_inode(b,&st)||unlink(b))ok=false;}
 else{
  if(known&&(!zowner_inode(a,&st)||unlink(a)))ok=false;
  if(known_b&&(!zowner_inode(b,&other)||unlink(b)))ok=false;
 }
 if(touched&&!dir_sync(parent)){ok=false;*clean=false;}
 zowner_leave(&x);
 if(!absent(a)||!absent(b))*clean=false;
 printf("ZELDA_OWNER_PROBE %s owner=%u add=%d\n",ok&&*clean?"OK":"FAILED",(unsigned)pp->st_uid,add);
 return ok&&*clean&&ready(deadline);
}
/* Read and verify the private candidate in the original context. Only the
 * destination create/write/fsync is done as owner; source stays private. */
static bool zowner_copy(const char *src,const char *dst,const char *parent,const struct stat *pp,
                        uint64_t size,const char *sha,const struct stat *perm,
                        struct stat *result,bool *created,double deadline){
 if(!size||size>16u*1024u*1024u||perm->st_uid!=pp->st_uid||perm->st_gid!=pp->st_gid||!regular_safe(perm))return false;
 if(!digest_path(src,size,sha,NULL,-1,NULL,deadline))return false;
 unsigned char *buf=malloc((size_t)size);if(!buf)return false;
 int fd=open(src,O_RDONLY|O_NOFOLLOW);struct stat a,b;size_t pos=0;
 bool ok=fd>=0&&!fstat(fd,&a)&&regular_safe(&a)&&a.st_size==(off_t)size;
 while(ok&&pos<(size_t)size){
  ssize_t n=read(fd,buf+pos,(size_t)size-pos);
  if(n<0&&errno==EINTR&&!stopped)continue;
  if(n<=0||!validtime(deadline)){ok=false;break;}pos+=(size_t)n;
 }
 if(ok)ok=!fstat(fd,&b)&&same_stat(&a,&b);
 if(fd>=0&&close(fd))ok=false;
 if(ok){
  struct sha256 h;unsigned char raw[32];char hex[65];sha_init(&h);sha_update(&h,buf,pos);sha_final(&h,raw);sha_hex(raw,hex);ok=!strcmp(hex,sha);
 }
 struct zowner x;
 if(!ok||!ready(deadline)||!zowner_parent(parent,pp,&x)){free(buf);return false;}
 fd=open(dst,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
 if(fd<0){printf("ZELDA_OWNER_COPY_OPEN_FAILED %s errno=%d\n",dst,errno);ok=false;}
 else{
  // Only an exact created inode can later be removed after a failed copy.
  *created=!fstat(fd,result)&&regular_safe(result);
  bool metadata=*created&&result->st_uid==perm->st_uid&&result->st_gid==perm->st_gid;
  if(*created&&!metadata)printf("ZELDA_OWNER_COPY_METADATA_MISMATCH uid=%u gid=%u expected_uid=%u expected_gid=%u\n",(unsigned)result->st_uid,(unsigned)result->st_gid,(unsigned)perm->st_uid,(unsigned)perm->st_gid);
  ok=metadata&&validtime(deadline)&&write_all(fd,buf,(size_t)size)&&!fchmod(fd,perm->st_mode&0777)&&!fsync(fd);
  if(close(fd))ok=false;
 }
 zowner_leave(&x);free(buf);
 if(ok){
  struct stat verified;
  ok=digest_path(dst,size,sha,NULL,-1,&verified,deadline)&&regular_safe(&verified)&&
    verified.st_dev==result->st_dev&&verified.st_ino==result->st_ino&&verified.st_uid==perm->st_uid&&
    verified.st_gid==perm->st_gid&&(verified.st_mode&0777)==(perm->st_mode&0777);
  if(ok)*result=verified;
 }
 return ok;
}
enum zop {ZRENAME,ZLINK,ZUNLINK,ZMKDIR};
static bool zowner_op(enum zop op,const char *parent,const struct stat *pp,const char *a,const char *b,mode_t mode,double deadline){
 if(!ready(deadline))return false;
 struct zowner x;if(!zowner_parent(parent,pp,&x))return false;
 int rc;
 switch(op){
 case ZRENAME:rc=rename(a,b);break;
 case ZLINK:rc=link(a,b);break;
 case ZUNLINK:rc=unlink(a);break;
 case ZMKDIR:rc=mkdir(a,mode);break;
 default:rc=-1;errno=EINVAL;
 }
 int err=errno;zowner_leave(&x);
 if(rc)printf("ZELDA_OWNER_OP_FAILED op=%d errno=%d path=%s\n",(int)op,err,a);
 return rc==0;
}
static bool zowner_chmod_new(const char *parent,const struct stat *pp,const char *path,const struct stat *created,mode_t mode,double deadline){
 if(!ready(deadline))return false;
 struct zowner x;if(!zowner_parent(parent,pp,&x))return false;
 struct stat st;
 bool ok=!lstat(path,&st)&&directory_safe(&st)&&st.st_dev==created->st_dev&&st.st_ino==created->st_ino&&
  st.st_uid==created->st_uid&&st.st_gid==created->st_gid&&!chmod(path,mode);
 zowner_leave(&x);return ok;
}
