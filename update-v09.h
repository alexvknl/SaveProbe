/* SPDX-License-Identifier: GPL-3.0-or-later */
static bool row_matches(sqlite3 *db,const struct planned *p,bool after){
 char v[META_CAP];return row_meta(db,active_title,p->name,v)&&!strcmp(v,after?p->meta:p->oldmeta);
}
static bool db_rows(sqlite3 *db,const struct planned *p,size_t n,bool after){
 for(size_t i=0;i<n;i++)if(!row_matches(db,&p[i],after))return false;
 return true;
}
static int nib(char c){return c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:-1;}
static bool update_row(sqlite3 *db,const struct planned *p){
 if(!row_matches(db,p,false))return false;
 char copy[META_CAP];strcpy(copy,p->meta);char *ptr=copy,*x=strsep(&ptr,":"),*end=NULL;errno=0;long long param=strtoll(x,&end,10);
 if(errno||!end||*end)return false;
 char v[4][1025];for(int i=0;i<4;i++){x=strsep(&ptr,":");if(!x)return false;size_t n=strlen(x);if(n%2||n>2048)return false;for(size_t j=0;j<n;j+=2){int a=nib(x[j]),b=nib(x[j+1]);if(a<0||b<0||!(a||b))return false;v[i][j/2]=(char)(a*16+b);}v[i][n/2]=0;}
 if(ptr)return false;
 sqlite3_stmt *st=NULL;bool ok=sqlite3_prepare_v2(db,"UPDATE savedata SET user_param=?1,main_title=?2,sub_title=?3,detail=?4,mtime=?5 WHERE title_id=?6 AND dir_name=?7 AND user_id=?8 AND account_id=?9",-1,&st,NULL)==SQLITE_OK;
 if(ok)ok=sqlite3_bind_int64(st,1,param)==SQLITE_OK;
 for(int i=0;i<4&&ok;i++)ok=sqlite3_bind_text(st,i+2,v[i],-1,SQLITE_TRANSIENT)==SQLITE_OK;
 if(ok)ok=sqlite3_bind_text(st,6,active_title,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_text(st,7,p->name+6,-1,SQLITE_STATIC)==SQLITE_OK&&sqlite3_bind_int64(st,8,TARGET_UID)==SQLITE_OK&&sqlite3_bind_int64(st,9,(sqlite3_int64)TARGET_AID)==SQLITE_OK&&sqlite3_step(st)==SQLITE_DONE&&sqlite3_changes(db)==1;
 sqlite3_finalize(st);return ok&&row_matches(db,p,true);
}
