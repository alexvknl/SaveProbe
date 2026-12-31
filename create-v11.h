/* SPDX-License-Identifier: GPL-3.0-or-later
 * Native addition, independently implemented. Uses source allocation values
 * and same-title, verified local ownership/default bookkeeping. Cross-title donor permitted only by the explicit 1.2 first-save route;
 * no icon or unsupported PFS layout; no arbitrary SQL input.
 */
static bool decode_v11(const char *meta,sqlite3_int64 *param,char fields[4][1025]){
 if(strlen(meta)>=META_CAP)return false;
 char copy[META_CAP];strcpy(copy,meta);char *rest=copy,*x=strsep(&rest,":"),*end=NULL;
 errno=0;long long n=strtoll(x,&end,10);if(errno||end==x||*end)return false;*param=n;
 for(int i=0;i<4;i++){
  x=strsep(&rest,":");if(!x)return false;size_t len=strlen(x);
  if(len>2048||len%2||(i==3&&(!len||len>192)))return false;
  for(size_t j=0;j<len;j+=2){int a=nib(x[j]),b=nib(x[j+1]);if(a<0||b<0||!(a||b))return false;fields[i][j/2]=(char)(a*16+b);}
  fields[i][len/2]=0;
 }
 return rest==NULL;
}
static bool created_row(sqlite3 *db,const struct planned *q){
 char v[META_CAP],r[ROW_CAP];
 return row_meta(db,active_title,q->name,v)&&!strcmp(v,q->meta)&&row_descriptor(db,active_title,q->name,q->size,r)&&!strcmp(r,q->row);
}
static bool insert_from_title(sqlite3 *db,const struct planned *q,const struct entry *template,const char *donor_title){
 struct row_v11 r;sqlite3_int64 param;char v[4][1025],checkrow[ROW_CAP],m[META_CAP];
 if(!template||!row_schema(db)||!row_absent(db,active_title,q->name)||
    !row_parse(q->row,q->size,&r)||!decode_v11(q->meta,&param,v)||
    !row_meta(db,donor_title,template->name,m)||strcmp(m,template->meta)||
    !row_descriptor(db,donor_title,template->name,(uint64_t)template->st.st_size,checkrow)||strcmp(checkrow,template->row))return false;
 sqlite3_stmt *st=NULL;
 /* No copying IDs. Preserve only validated local default columns; all save
    content metadata and allocation counters originate from the verified source. */
 const char *sql="INSERT INTO savedata (title_id,dir_name,main_title,sub_title,detail,tmp_dir_name,is_broken,user_param,"
 "blocks,free_blocks,size_kib,mtime,fake_broken,account_id,user_id,faked_owner,cloud_icon_url,cloud_revision,"
 "game_title_id,system_blocks,convert_performance,account_id_in_usb_path) "
 "SELECT ?16,?5,?6,?7,?8,tmp_dir_name,0,?9,?10,?11,?12,?13,0,account_id,user_id,0,cloud_icon_url,0,"
 "CASE WHEN title_id=?16 THEN game_title_id ELSE ?16 END,?14,?15,account_id_in_usb_path FROM savedata "
 "WHERE title_id=?1 AND dir_name=?2 AND user_id=?3 AND account_id=?4";
 bool ok=sqlite3_prepare_v2(db,sql,-1,&st,NULL)==SQLITE_OK&&row_bind_identity(st,donor_title,template->name);
 if(ok)ok=sqlite3_bind_text(st,16,active_title,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(st,5,q->name+6,-1,SQLITE_STATIC)==SQLITE_OK;
 for(int i=0;i<3&&ok;i++)ok=sqlite3_bind_text(st,6+i,v[i],-1,SQLITE_TRANSIENT)==SQLITE_OK;
 if(ok)ok=sqlite3_bind_int64(st,9,param)==SQLITE_OK&&sqlite3_bind_int64(st,10,r.blocks)==SQLITE_OK&&
  sqlite3_bind_int64(st,11,r.free_blocks)==SQLITE_OK&&sqlite3_bind_int64(st,12,r.size_kib)==SQLITE_OK&&
  sqlite3_bind_text(st,13,v[3],-1,SQLITE_TRANSIENT)==SQLITE_OK&&sqlite3_bind_int64(st,14,r.system_blocks)==SQLITE_OK&&
  sqlite3_bind_int64(st,15,r.convert)==SQLITE_OK&&sqlite3_step(st)==SQLITE_DONE&&sqlite3_changes(db)==1;
 sqlite3_finalize(st);return ok&&created_row(db,q);
}
static bool removal_row(sqlite3 *db,const struct planned *q){
 char r[ROW_CAP];
 return row_schema(db)&&row_matches(db,q,false)&&row_descriptor(db,active_title,q->name,q->size,r)&&!strcmp(r,q->row);
}
static bool delete_native_row(sqlite3 *db,const struct planned *q){
 if(!q->deleted||!removal_row(db,q))return false;
 sqlite3_stmt *st=NULL;
 bool ok=sqlite3_prepare_v2(db,"DELETE FROM savedata WHERE title_id=?1 AND dir_name=?2 AND user_id=?3 AND account_id=?4",-1,&st,NULL)==SQLITE_OK&&
         row_bind_identity(st,active_title,q->name)&&sqlite3_step(st)==SQLITE_DONE&&sqlite3_changes(db)==1;
 sqlite3_finalize(st);return ok&&row_absent(db,active_title,q->name);
}
static bool db_rows_v11(sqlite3 *db,const struct planned *p,size_t n,bool after){
 bool has_new=false;for(size_t i=0;i<n;i++)if(*p[i].row)has_new=true;
 if(!has_new)return db_rows(db,p,n,after);
 for(size_t i=0;i<n;i++){
  if(p[i].deleted){if(after?!row_absent(db,active_title,p[i].name):!removal_row(db,&p[i]))return false;}
  else if(*p[i].row){if(after?!created_row(db,&p[i]):!row_absent(db,active_title,p[i].name))return false;}
  else if(!row_matches(db,&p[i],after))return false;
 }
 return true;
}
