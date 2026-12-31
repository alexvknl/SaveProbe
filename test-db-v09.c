#include <sqlite3.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <assert.h>
#define META_CAP 8300
#define TARGET_UID 0x00001002
#define TARGET_AID UINT64_C(0x5555666677778888)
static char active_title[]="PPSA38500";
static bool safe_name(const char *s){return !strncmp(s,"sdimg_",6)&&s[6]&&strlen(s)<256;}
struct planned {char name[256],oldmeta[META_CAP],meta[META_CAP];};
#include "meta-v09.h"
#include "update-v09.h"
static void sql(sqlite3 *db,const char *q){assert(sqlite3_exec(db,q,NULL,NULL,NULL)==SQLITE_OK);}
int main(void){
 sqlite3 *db=NULL;assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
 sql(db,"CREATE TABLE savedata(title_id TEXT,dir_name TEXT,user_param INTEGER,main_title TEXT,sub_title TEXT,detail TEXT,mtime TEXT,is_broken INTEGER,account_id INTEGER,user_id INTEGER)");
 sqlite3_stmt *st=NULL;assert(sqlite3_prepare_v2(db,"INSERT INTO savedata VALUES('PPSA38500','slot',1,'Test Game','Old','','2020-01-01T13:00:00Z',0,?1,?2)",-1,&st,NULL)==SQLITE_OK);
 sqlite3_bind_int64(st,1,TARGET_AID);sqlite3_bind_int64(st,2,TARGET_UID);assert(sqlite3_step(st)==SQLITE_DONE);sqlite3_finalize(st);
 struct planned p={0};strcpy(p.name,"sdimg_slot");assert(row_meta(db,active_title,p.name,p.oldmeta));
 assert(!strcmp(p.oldmeta,"1:546573742047616d65:4f6c64::323032302d30312d30315431333a30303a30305a"));
 strcpy(p.meta,"2:546573742047616d65:4e6577::323032302d30312d30315431343a30303a30305a");
 sql(db,"BEGIN IMMEDIATE");assert(db_rows(db,&p,1,false));assert(update_row(db,&p));assert(db_rows(db,&p,1,true));sql(db,"ROLLBACK");assert(db_rows(db,&p,1,false));
 assert(update_row(db,&p));assert(db_rows(db,&p,1,true));assert(!update_row(db,&p));
 sql(db,"UPDATE savedata SET account_id=0");char meta[META_CAP];assert(!row_meta(db,active_title,p.name,meta));assert(!strcmp(meta,"-"));
 sqlite3_close(db);puts("PASS: native row encoding, guarded update, rollback, wrong-account rejection");return 0;
}
