/* SPDX-License-Identifier: GPL-3.0-or-later
 * Narrow native row capability. No DB writes during discovery. Only protected
 * images in existing title directories are eligible for experimental additions.
 */
#define ROW_CAP 128
struct row_v11 { sqlite3_int64 blocks, free_blocks, size_kib, system_blocks, convert; };
static bool row_parse(const char *s,uint64_t size,struct row_v11 *r){
 char *end=NULL;long long v[5];const char *p=s;
 for(int i=0;i<5;i++){
  if(!p||*p<'0'||*p>'9')return false;
  errno=0;v[i]=strtoll(p,&end,10);
  if(errno||end==p||v[i]<0||(i==4?*end!=0:*end!=':'))return false;
  p=end+1;
 }
 if(size==0||size%65536||v[0]!=(sqlite3_int64)(size/65536)||
    v[2]!=(sqlite3_int64)(size/1024)||v[1]>v[0]||v[3]>v[0]||v[4]>1)return false;
 *r=(struct row_v11){v[0],v[1],v[2],v[3],v[4]};return true;
}
static bool row_schema(sqlite3 *db){
 static const char *names[]={"id","title_id","dir_name","main_title","sub_title","detail","tmp_dir_name",
  "is_broken","user_param","blocks","free_blocks","size_kib","mtime","fake_broken","account_id","user_id",
  "faked_owner","cloud_icon_url","cloud_revision","game_title_id","system_blocks","convert_performance","account_id_in_usb_path"};
 sqlite3_stmt *st=NULL;uint32_t mask=0;int rc;
 bool ok=sqlite3_prepare_v2(db,"PRAGMA table_xinfo(savedata)",-1,&st,NULL)==SQLITE_OK;
 while(ok&&(rc=sqlite3_step(st))==SQLITE_ROW){
  const char *n=(const char*)sqlite3_column_text(st,1);const char *type=(const char*)sqlite3_column_text(st,2);
  unsigned i=0;while(i<sizeof(names)/sizeof(*names)&&n&&strcmp(names[i],n))i++;
  if(!n||i>=sizeof(names)/sizeof(*names)||(mask&(1u<<i))||sqlite3_column_int(st,6)!=0||
     (i==0?(!type||strcasecmp(type,"INTEGER")||sqlite3_column_int(st,5)!=1):sqlite3_column_int(st,5)!=0)){ok=false;break;}
  mask|=1u<<i;
 }
 if(ok)ok=rc==SQLITE_DONE&&mask==((1u<<23)-1);
 sqlite3_finalize(st);st=NULL;
 if(ok)ok=sqlite3_prepare_v2(db,"PRAGMA foreign_key_list(savedata)",-1,&st,NULL)==SQLITE_OK&&sqlite3_step(st)==SQLITE_DONE;
 sqlite3_finalize(st);return ok;
}
static bool row_bind_identity(sqlite3_stmt *st,const char *title,const char *name){
 return sqlite3_bind_text(st,1,title,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(st,2,name+6,-1,SQLITE_STATIC)==SQLITE_OK&&
  sqlite3_bind_int64(st,3,TARGET_UID)==SQLITE_OK&&sqlite3_bind_int64(st,4,(sqlite3_int64)TARGET_AID)==SQLITE_OK;
}
static bool row_descriptor(sqlite3 *db,const char *title,const char *name,uint64_t size,char out[ROW_CAP]){
 strcpy(out,"-");if(!safe_name(name))return false;
 sqlite3_stmt *st=NULL;
 /* Reject abnormal, cloud-managed, fake-owner or non-default bookkeeping rows.
    Actual numeric allocation data come from the source snapshot, never estimates. */
 const char *sql="SELECT blocks,free_blocks,size_kib,system_blocks,convert_performance FROM savedata "
 "WHERE title_id=?1 AND dir_name=?2 AND user_id=?3 AND account_id=?4 AND is_broken=0 AND fake_broken=0 "
 "AND faked_owner=0 AND cloud_revision=0 AND coalesce(cloud_icon_url,'')='' "
 "AND coalesce(tmp_dir_name,'')='' AND coalesce(account_id_in_usb_path,0)=0 "
 "AND (game_title_id=title_id OR coalesce(game_title_id,'')='')";
 bool ok=sqlite3_prepare_v2(db,sql,-1,&st,NULL)==SQLITE_OK&&row_bind_identity(st,title,name)&&sqlite3_step(st)==SQLITE_ROW;
 for(int i=0;i<5&&ok;i++)ok=sqlite3_column_type(st,i)==SQLITE_INTEGER;
 if(ok){int n=snprintf(out,ROW_CAP,"%lld:%lld:%lld:%lld:%lld",
 (long long)sqlite3_column_int64(st,0),(long long)sqlite3_column_int64(st,1),(long long)sqlite3_column_int64(st,2),
 (long long)sqlite3_column_int64(st,3),(long long)sqlite3_column_int64(st,4));
 struct row_v11 r;ok=n>0&&n<ROW_CAP&&row_parse(out,size,&r)&&sqlite3_step(st)==SQLITE_DONE;}
 sqlite3_finalize(st);if(!ok)strcpy(out,"-");return ok;
}
static bool row_absent(sqlite3 *db,const char *title,const char *name){
 sqlite3_stmt *st=NULL; bool ok=sqlite3_prepare_v2(db,"SELECT count(*) FROM savedata WHERE title_id=?1 AND dir_name=?2",-1,&st,NULL)==SQLITE_OK;
 if(ok)ok=sqlite3_bind_text(st,1,title,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(st,2,name+6,-1,SQLITE_STATIC)==SQLITE_OK&&
 sqlite3_step(st)==SQLITE_ROW&&sqlite3_column_int(st,0)==0&&sqlite3_step(st)==SQLITE_DONE;
 sqlite3_finalize(st);return ok;
}
