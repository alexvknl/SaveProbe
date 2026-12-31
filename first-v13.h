/* SPDX-License-Identifier: GPL-3.0-or-later
 * First-save proof and local donor. A donor contributes only verified local
 * filesystem permissions and account/default DB fields, never game content.
 */
static bool title_count(sqlite3 *db,const char *title,size_t count){
 sqlite3_stmt *st=NULL;
 bool ok=sqlite3_prepare_v2(db,"SELECT count(*) FROM savedata WHERE title_id=?1 COLLATE NOCASE",-1,&st,NULL)==SQLITE_OK;
 if(ok)ok=sqlite3_bind_text(st,1,title,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_step(st)==SQLITE_ROW&&
  sqlite3_column_int64(st,0)==(sqlite3_int64)count&&sqlite3_step(st)==SQLITE_DONE;
 sqlite3_finalize(st);return ok;
}
static bool title_empty(sqlite3 *db,const char *title){return title_count(db,title,0);}
static bool first_absent(const char *title){
 char path[256];struct stat st;
 if(!strcmp(title,"PPSA93339")||!strcmp(title,"PPSA01651")||!root_path(path,TARGET_UID,title))return false;
 if(!lstat(path,&st)||errno!=ENOENT)return false;
 char *end=strrchr(path,'/');if(!end)return false;*end=0;
 return !lstat(path,&st)&&S_ISDIR(st.st_mode)&&!st.st_flags&&!(st.st_mode&(S_ISUID|S_ISGID|S_ISTXT));
}
static bool empty_proof(const struct snapshot *s){
 if(s->count||!s->missing||!first_absent(s->title)||!db_header())return false;
 sqlite3 *db=NULL;bool ok=sqlite3_open_v2(PROBE_DB,&db,SQLITE_OPEN_READONLY,NULL)==SQLITE_OK;
 if(ok){sqlite3_busy_timeout(db,500);ok=db_exec(db,"BEGIN")&&row_schema(db)&&db_known(db)&&title_empty(db,s->title);}
 if(db&&sqlite3_close(db)!=SQLITE_OK)ok=false;
 return ok&&first_absent(s->title)&&db_header();
}
static bool safe_donor_stat(const struct stat *st,bool dir){
 return (dir?S_ISDIR(st->st_mode):S_ISREG(st->st_mode)&&st->st_nlink==1)&&!st->st_flags&&
  !(st->st_mode&(S_ISUID|S_ISGID|S_ISTXT));
}
static bool donor(sqlite3 *db,const char *target,struct entry *e,char title[10],struct stat *folder){
 sqlite3_stmt *q=NULL;const char *sql="SELECT title_id,dir_name,size_kib FROM savedata WHERE user_id=?1 AND account_id=?2 AND title_id<>?3 ORDER BY title_id,dir_name LIMIT 512";
 bool ok=sqlite3_prepare_v2(db,sql,-1,&q,NULL)==SQLITE_OK&&sqlite3_bind_int64(q,1,TARGET_UID)==SQLITE_OK&&
  sqlite3_bind_int64(q,2,(sqlite3_int64)TARGET_AID)==SQLITE_OK&&sqlite3_bind_text(q,3,target,-1,SQLITE_STATIC)==SQLITE_OK;
 bool found=false;
 while(ok&&sqlite3_step(q)==SQLITE_ROW){
  const char *t=(const char*)sqlite3_column_text(q,0),*n=(const char*)sqlite3_column_text(q,1);
  if(!t||!n||!valid_title(t)||strncmp(t,"PPSA",4)||!strcmp(t,"PPSA93339")||!strcmp(t,"PPSA01651")||strlen(n)>249)continue;
  snprintf(e->name,sizeof(e->name),"sdimg_%s",n);
  if(!safe_name(e->name)||!strncmp(e->name,"sdimg_sce_bu_",13))continue;
  char root[256],path[512];
  if(!root_path(root,TARGET_UID,t)||lstat(root,folder)||!safe_donor_stat(folder,true)||
   !make_path(path,root,e->name)||lstat(path,&e->st)||!safe_donor_stat(&e->st,false)||
   e->st.st_size<=0||!geometry(path,(uint64_t)e->st.st_size))continue;
  if(!row_meta(db,t,e->name,e->meta)||!row_descriptor(db,t,e->name,(uint64_t)e->st.st_size,e->row))continue;
  strcpy(title,t);found=true;break;
 }
 sqlite3_finalize(q);return found;
}
static bool first_mkdir(const char *root,const struct stat *permissions){
 char parent[256];if(strlen(root)>=sizeof(parent))return false;strcpy(parent,root);
 char *end=strrchr(parent,'/');if(!end)return false;*end=0;
 int p=open(parent,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);if(p<0)return false;
 bool ok=mkdir(root,0700)==0;int fd=ok?open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW):-1;
 struct stat st;
 if(fd<0)ok=false;
 if(ok)ok=!fstat(fd,&st);
 if(ok&&(st.st_uid!=permissions->st_uid||st.st_gid!=permissions->st_gid))ok=!fchown(fd,permissions->st_uid,permissions->st_gid);
 if(ok)ok=!fchmod(fd,permissions->st_mode&0777)&&!fstat(fd,&st)&&st.st_uid==permissions->st_uid&&
  st.st_gid==permissions->st_gid&&(st.st_mode&0777)==(permissions->st_mode&0777)&&st.st_flags==permissions->st_flags&&
  !fsync(fd)&&!fsync(p);
 if(fd>=0)close(fd);
 close(p);return ok;
}
