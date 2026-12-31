/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Stage publication on the destination filesystem. No game save is replaced
 * during preparation; the non-.sav temporary names do not enter inventories. */
static bool zpub_path(char out[512],const char *parent,const char *id,size_t idx){
 char leaf[80];int n=snprintf(leaf,sizeof(leaf),".sp132-%s-%zu.tmp",id,idx);
 return n>0&&(size_t)n<sizeof(leaf)&&make_path(out,parent,leaf);
}
static bool zpub_guard(const char *operation,const char *name,double deadline){
 if(!log_sync()){printf("ZELDA_LOG_SYNC_FAILED %s %s errno=%d\n",operation,name,errno);return false;}
 if(!ready(deadline)){printf("ZELDA_QUIET_CHECK_FAILED %s %s\n",operation,name);return false;}
 return true;
}
static bool zpub_rename(const char *src,const char *dst,const char *name,double deadline){
 if(!zpub_guard("rename",name,deadline))return false;
 if(rename(src,dst)){printf("ZELDA_RENAME_FAILED %s errno=%d\n",name,errno);return false;}
 return true;
}
