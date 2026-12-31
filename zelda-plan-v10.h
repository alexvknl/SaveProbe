/* SPDX-License-Identifier: GPL-3.0-or-later */
static bool zslot_name(const char *n){
 const char *p=n;
 if(strncmp(p,"slot_",5))return false;
 p+=5; size_t d=0;while(*p>='0'&&*p<='9'){p++;d++;}
 return d>=2&&d<=6&&(!strcmp(p,"/caption.sav")||!strcmp(p,"/progress.sav"));
}
static bool zdir_path(char out[512],const char *root,const char *name){
 if(!zslot_name(name))return false;
 char dir[32];size_t n=(size_t)(strchr(name,'/')-name);
 if(n>=sizeof(dir))return false;
 memcpy(dir,name,n);dir[n]=0;return make_path(out,root,dir);
}
static size_t find_entry(const struct snapshot *s,const char *name){
 for(size_t i=0;i<s->count;i++)if(!strcmp(name,s->entries[i].name))return i;
 return s->count;
}
static bool regular_safe(const struct stat *st){
 return S_ISREG(st->st_mode)&&st->st_nlink==1&&!st->st_flags&&!(st->st_mode&(S_ISUID|S_ISGID|S_ISTXT));
}
static bool directory_safe(const struct stat *st){
 return S_ISDIR(st->st_mode)&&!st->st_flags&&!(st->st_mode&(S_ISUID|S_ISGID|S_ISTXT));
}
static bool parse_zplan(char *body,const struct snapshot *before,struct planned *p,size_t *count,char id[33]){
 char *line=strsep(&body,"\n");if(!line||!hex_ok(line,32))return false;
 strcpy(id,line);*count=0;
 while((line=strsep(&body,"\n"))!=NULL){
  if(!*line)continue;
  if(*count>=MAX_ENTRIES)return false;
  char *f[7];for(int i=0;i<7;i++)f[i]=strsep(&line,"\t");
  bool remove=line&&!strcmp(line,"DEL");
  if((line&&!remove)||!f[6]||!zslot_name(f[0])||(remove?strcmp(f[2],"-")!=0:!hex_ok(f[2],64))||
     !(hex_ok(f[4],64)||!strcmp(f[4],"-"))||strcmp(f[5],"-")||strcmp(f[6],"-")||
     (strcmp(f[3],"console_a")&&strcmp(f[3],"console_b"))||!strcmp(f[3],PROBE_CONSOLE))return false;
  struct planned *q=&p[(*count)++];
  strcpy(q->name,f[0]);strcpy(q->sha,f[2]);strcpy(q->oldsha,f[4]);strcpy(q->t.origsha,f[4]);strcpy(q->t.newsha,f[2]);
  char *end=NULL;errno=0;q->size=strtoull(f[1],&end,10);
  if(errno||!end||*end||!q->size||q->size>16u*1024u*1024u)return false;
  for(size_t j=0;j+1<*count;j++)if(!strcmp(p[j].name,q->name))return false;
  q->idx=find_entry(before,q->name);q->t.local=remove;
  if(q->idx==before->count){if(remove||strcmp(q->oldsha,"-"))return false;}
  else{
   const struct entry *e=&before->entries[q->idx];char sha[65];sha_hex(e->digest,sha);
   if(strcmp(q->oldsha,sha)||!regular_safe(&e->st)||(remove&&(uint64_t)e->st.st_size!=q->size))return false;
  }
 }
 if(!*count)return false;
 /* A new slot requires both files. Existing slots may only receive their pair. */
 for(size_t i=0;i<*count;i++){
  char other[256];strcpy(other,p[i].name);char *slash=strchr(other,'/');
  strcpy(slash+1,!strcmp(slash+1,"progress.sav")?"caption.sav":"progress.sav");
  bool pair=false;
  for(size_t j=0;j<*count;j++)if(!strcmp(other,p[j].name)){
   if((p[i].idx==before->count)!=(p[j].idx==before->count)||p[i].t.local!=p[j].t.local)return false;
   pair=true;
  }
  if(!pair)return false;
 }
 return true;
}
