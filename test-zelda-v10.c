#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <sys/stat.h>
#include <assert.h>
#include "saveprobe-v03-sha256.h"
#define st_flags st_rdev /* Linux fixture models the PS5 stat field as zero. */
#ifndef S_ISTXT
#define S_ISTXT S_ISVTX
#endif
#define MAX_ENTRIES 8
#define PROBE_CONSOLE "console_b"
struct entry {char name[256];struct stat st;unsigned char digest[32];};
struct snapshot {size_t count;struct entry entries[MAX_ENTRIES];};
struct task {char origsha[65],newsha[65];bool local;};
struct planned {struct task t;char name[256],sha[65],oldsha[65];uint64_t size;size_t idx;};
static bool make_path(char p[512],const char *root,const char *name){int n=snprintf(p,512,"%s/%s",root,name);return n>0&&n<512;}
static bool hex_ok(const char *s,size_t n){return strlen(s)==n&&strspn(s,"0123456789abcdef")==n;}
#include "zelda-plan-v10.h"
static const char *sha="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char *old="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static bool plan(const struct snapshot *s,const char *n1,const char *n2,const char *oldsha,const char *cid){
 char body[2048],id[33];size_t n=0;struct planned p[MAX_ENTRIES]={0};
 int l=snprintf(body,sizeof(body),"0123456789abcdef0123456789abcdef\n%s\t1000\t%s\t%s\t%s\t-\t-\n",n1,sha,cid,oldsha);
 if(n2)snprintf(body+l,sizeof(body)-(size_t)l,"%s\t2000\t%s\t%s\t%s\t-\t-\n",n2,sha,cid,oldsha);
 return parse_zplan(body,s,p,&n,id);
}
int main(void){
 struct snapshot s={0};s.count=2;
 strcpy(s.entries[0].name,"slot_00/caption.sav");strcpy(s.entries[1].name,"slot_00/progress.sav");
 for(int i=0;i<2;i++){memset(s.entries[i].digest,0xbb,32);s.entries[i].st.st_mode=S_IFREG|0644;s.entries[i].st.st_nlink=1;}
 assert(plan(&s,"slot_00/caption.sav","slot_00/progress.sav",old,"console_a"));
 assert(plan(&s,"slot_01/caption.sav","slot_01/progress.sav","-","console_a"));
 assert(!plan(&s,"slot_01/caption.sav",NULL,"-","console_a"));
 assert(!plan(&s,"slot_01/caption.sav","slot_02/progress.sav","-","console_a"));
 assert(!plan(&s,"slot_00/caption.sav","slot_00/progress.sav",sha,"console_a"));
 assert(!plan(&s,"slot_01/caption.sav","slot_01/progress.sav","-","console_b"));
 assert(!plan(&s,"slot_01/../caption.sav","slot_01/progress.sav","-","console_a"));
 assert(!plan(&s,"account.sav","option.sav","-","console_a"));
 s.entries[0].st.st_size=1000;s.entries[1].st.st_size=2000;
 char body[2048],id[33];size_t n=0;struct planned p[MAX_ENTRIES]={0};
 snprintf(body,sizeof(body),"0123456789abcdef0123456789abcdef\nslot_00/caption.sav\t1000\t-\tconsole_a\t%s\t-\t-\tDEL\nslot_00/progress.sav\t2000\t-\tconsole_a\t%s\t-\t-\tDEL",old,old);
 assert(parse_zplan(body,&s,p,&n,id)&&n==2&&p[0].t.local&&p[1].t.local);
 snprintf(body,sizeof(body),"0123456789abcdef0123456789abcdef\nslot_00/caption.sav\t1000\t-\tconsole_a\t%s\t-\t-\tDEL",old);
 assert(!parse_zplan(body,&s,p,&n,id));
 snprintf(body,sizeof(body),"0123456789abcdef0123456789abcdef\nslot_01/caption.sav\t1000\t-\tconsole_a\t%s\t-\t-\tDEL\nslot_01/progress.sav\t2000\t-\tconsole_a\t%s\t-\t-\tDEL",old,old);
 assert(!parse_zplan(body,&s,p,&n,id));
 puts("PASS: Zelda native plan validation (11 cases)");
 return 0;
}
