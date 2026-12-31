#define _GNU_SOURCE
#include "sqlite3.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <assert.h>
#include <sys/stat.h>
#define META_CAP 8300
#define TARGET_UID 0x00001002
#define TARGET_AID UINT64_C(0x5555666677778888)
static char active_title[]="PPSA12345";
static bool safe_name(const char *s){return !strncmp(s,"sdimg_",6)&&s[6]&&strlen(s)<256;}
#include "meta-v09.h"
#include "native-rows-v11.h"
struct entry {char name[256],meta[META_CAP],row[ROW_CAP];struct stat st;};
struct planned {char name[256],oldmeta[META_CAP],meta[META_CAP],row[ROW_CAP];uint64_t size;bool deleted;};
#include "update-v09.h"
#include "create-v11.h"
static void sql(sqlite3 *db,const char *q){assert(sqlite3_exec(db,q,NULL,NULL,NULL)==SQLITE_OK);}
int main(void){
 sqlite3 *db=NULL;assert(sqlite3_open(":memory:",&db)==SQLITE_OK);
 sql(db,"CREATE TABLE savedata(id INTEGER PRIMARY KEY,title_id TEXT,dir_name TEXT,main_title TEXT,sub_title TEXT,detail TEXT,tmp_dir_name TEXT,is_broken INTEGER,user_param INTEGER,blocks INTEGER,free_blocks INTEGER,size_kib INTEGER,mtime TEXT,fake_broken INTEGER,account_id INTEGER,user_id INTEGER,faked_owner INTEGER,cloud_icon_url TEXT,cloud_revision INTEGER,game_title_id TEXT,system_blocks INTEGER,convert_performance INTEGER,account_id_in_usb_path INTEGER,UNIQUE(title_id,dir_name))");
 assert(row_schema(db));
 sqlite3_stmt *st=NULL;assert(sqlite3_prepare_v2(db,"INSERT INTO savedata VALUES(NULL,'PPSA12345','slot0','Game','Start','','',0,1,2,1,128,'2020-01-01T13:00:00Z',0,?1,?2,0,'',0,'PPSA12345',1,0,0)",-1,&st,NULL)==SQLITE_OK);
 sqlite3_bind_int64(st,1,TARGET_AID);sqlite3_bind_int64(st,2,TARGET_UID);assert(sqlite3_step(st)==SQLITE_DONE);sqlite3_finalize(st);
 struct entry template={0};strcpy(template.name,"sdimg_slot0");template.st.st_size=131072;assert(row_meta(db,active_title,template.name,template.meta));assert(row_descriptor(db,active_title,template.name,131072,template.row));
 struct planned p={0};strcpy(p.name,"sdimg_slot1");strcpy(p.meta,"2:47616d65:4e6577::323032302d30312d30315431343a30303a30305a");strcpy(p.row,"3:1:192:1:0");p.size=196608;
 struct row_v11 r;assert(row_parse(p.row,p.size,&r));assert(!row_parse("3:4:192:1:0",p.size,&r));assert(!row_parse(p.row,131072,&r));assert(!row_parse("3:1:192:1:0:1",p.size,&r));
 sql(db,"BEGIN IMMEDIATE");assert(db_rows_v11(db,&p,1,false));assert(insert_from_title(db,&p,&template,active_title));assert(db_rows_v11(db,&p,1,true));assert(!insert_from_title(db,&p,&template,active_title));sql(db,"ROLLBACK");assert(db_rows_v11(db,&p,1,false));
 // Changed template must fail, and the original row must remain intact.
 sql(db,"UPDATE savedata SET cloud_revision=1 WHERE dir_name='slot0'");assert(!insert_from_title(db,&p,&template,active_title));sql(db,"UPDATE savedata SET cloud_revision=0 WHERE dir_name='slot0'");
 sql(db,"UPDATE savedata SET account_id=0");assert(!insert_from_title(db,&p,&template,active_title));char fix[100];snprintf(fix,sizeof(fix),"UPDATE savedata SET account_id=%lld",(long long)TARGET_AID);sql(db,fix);
 assert(insert_from_title(db,&p,&template,active_title));assert(created_row(db,&p));
 char old[META_CAP];assert(row_meta(db,active_title,template.name,old)&&!strcmp(old,template.meta));
 // Cross-title insert uses local donor identity, not donor title.
 strcpy(active_title,"PPSA12346");strcpy(p.name,"sdimg_first");
 assert(insert_from_title(db,&p,&template,"PPSA12345"));assert(created_row(db,&p));
 assert(!insert_from_title(db,&p,&template,"PPSA12345"));
 // Delete only the selected account's exact row, rehearsal rollback and durable DB commit.
 struct planned rem={0};strcpy(rem.name,p.name);strcpy(rem.oldmeta,p.meta);strcpy(rem.row,p.row);rem.size=p.size;rem.deleted=true;
 assert(removal_row(db,&rem));sql(db,"BEGIN IMMEDIATE");
 assert(db_rows_v11(db,&rem,1,false));assert(delete_native_row(db,&rem));assert(db_rows_v11(db,&rem,1,true));assert(!delete_native_row(db,&rem));sql(db,"ROLLBACK");
 assert(db_rows_v11(db,&rem,1,false));
 strcpy(rem.row,"3:0:192:1:0");assert(!delete_native_row(db,&rem));strcpy(rem.row,p.row);
 sql(db,"BEGIN IMMEDIATE");assert(delete_native_row(db,&rem));sql(db,"COMMIT");assert(row_absent(db,active_title,rem.name));
 assert(row_meta(db,"PPSA12345","sdimg_slot0",old)&&!strcmp(old,template.meta));
 sql(db,"ALTER TABLE savedata ADD COLUMN unknown TEXT");assert(!row_schema(db));
 sqlite3_close(db);puts("PASS: native creation/deletion row schema, owner, allocation, rehearsal, duplicate rejection and untouched template");return 0;
}
