/* SPDX-License-Identifier: GPL-3.0-or-later */
static bool row_meta(sqlite3 *db,const char *title,const char *name,char out[META_CAP]){
 strcpy(out,"-");if(!safe_name(name))return false;
 sqlite3_stmt *st=NULL;
 bool ok=sqlite3_prepare_v2(db,"SELECT user_param,main_title,sub_title,detail,mtime,is_broken,account_id,user_id FROM savedata WHERE title_id=?1 AND dir_name=?2",-1,&st,NULL)==SQLITE_OK;
 if(ok)ok=sqlite3_bind_text(st,1,title,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(st,2,name+6,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_step(st)==SQLITE_ROW;
 if(ok)ok=sqlite3_column_type(st,0)==SQLITE_INTEGER&&sqlite3_column_type(st,5)==SQLITE_INTEGER&&sqlite3_column_int64(st,5)==0&&sqlite3_column_type(st,6)==SQLITE_INTEGER&&(uint64_t)sqlite3_column_int64(st,6)==TARGET_AID&&sqlite3_column_type(st,7)==SQLITE_INTEGER&&(uint32_t)sqlite3_column_int64(st,7)==TARGET_UID;
 size_t pos=0;if(ok){int n=snprintf(out,META_CAP,"%lld",(long long)sqlite3_column_int64(st,0));ok=n>0&&n<32;pos=ok?(size_t)n:0;}
 static const char digits[]="0123456789abcdef";
 for(int i=1;i<=4&&ok;i++){
  const unsigned char *v=sqlite3_column_text(st,i);int n=sqlite3_column_bytes(st,i);
  if(sqlite3_column_type(st,i)!=SQLITE_TEXT||!v||n<0||n>1024||(i==4&&(n==0||n>96))||memchr(v,0,(size_t)n)||pos+2*(size_t)n+2>META_CAP){ok=false;break;}
  out[pos++]=':';for(int z=0;z<n;z++){out[pos++]=digits[v[z]>>4];out[pos++]=digits[v[z]&15];}out[pos]=0;
 }
 if(ok)ok=sqlite3_step(st)==SQLITE_DONE;
 sqlite3_finalize(st);if(!ok)strcpy(out,"-");return ok;
}
