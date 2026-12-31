/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <assert.h>
#include <stdio.h>
#include "sfo-v05.h"
#include "ppr-layout-v13.h"
static void set16(unsigned char *p,uint16_t x){p[0]=(unsigned char)x;p[1]=(unsigned char)(x>>8);}
int main(void){
 static unsigned char h[PPR_HEAD],s[1024],before[1024];
 set64(h,2);set64(h+8,20130315);set16(h+0x1c,13);set32(h+0x20,65536);set32(h+0x24,1);set64(h+0x38,2);memcpy(h+0x800,"pfsSKKey",8);
 assert(ppr_header(h,sizeof(h),131072));h[0xc00]=1;assert(!ppr_header(h,sizeof(h),131072));h[0xc00]=0;
 assert(!ppr_header(h,sizeof(h),65536));h[0x368]=1;assert(!ppr_header(h,sizeof(h),131072));
 const char *keys[]={"FORMAT","SAVEDATA_BLOCKS","SYSTEM_BLOCKS","TITLE_ID","SAVEDATA_DIRECTORY","ACCOUNT_ID","USER_ID"};
 const unsigned char *vals[]={(const unsigned char*)"ppr",(const unsigned char*)"\2\0\0\0",(const unsigned char*)"\0\0\0\0",(const unsigned char*)"PPSA28101",(const unsigned char*)"slot",(const unsigned char*)"\1\0\0\0\0\0\0\0",(const unsigned char*)"\3\0\0\0"};
 const unsigned lens[]={4,4,4,9,5,8,4};
 memcpy(s,"\0PSF",4);set32(s+4,0x101);set32(s+8,132);set32(s+12,300);set32(s+16,7);
 unsigned kp=0,dp=0;for(unsigned i=0;i<7;i++){
  unsigned char *e=s+20+i*16;set16(e,kp);set16(e+2,(i==0||i==3||i==4)?0x0204:0x0404);set32(e+4,lens[i]);set32(e+8,lens[i]);set32(e+12,dp);
  strcpy((char*)s+132+kp,keys[i]);kp+=(unsigned)strlen(keys[i])+1;memcpy(s+300+dp,vals[i],lens[i]);dp+=lens[i];
 }
 assert(ppr_sfo(s,sizeof(s),131072));
 assert(ppr_identity(s,sizeof(s),"PPSA28101","sdimg_slot",1,3));
 assert(!ppr_identity(s,sizeof(s),"PPSA28101","sdimg_bad",1,3));
 assert(!ppr_sfo(s,sizeof(s),196608));
 memcpy(before,s,sizeof(s));assert(resign_owner(s,sizeof(s),1,3,UINT64_C(0x102030405),17));
 assert(ppr_sfo(s,sizeof(s),131072)&&ppr_identity(s,sizeof(s),"PPSA28101","sdimg_slot",UINT64_C(0x102030405),17));
 struct owner o;assert(owner_fields(s,sizeof(s),&o));
 for(size_t i=0;i<sizeof(s);i++)if(i<o.aid||i>=o.aid+8){if(i<o.uid||i>=o.uid+4)assert(s[i]==before[i]);}
 // Malformed overlapping field storage must be rejected before owner edit.
 set32(s+20+6*16+12,(uint32_t)(o.aid-300));assert(!ppr_sfo(s,sizeof(s),131072));
 puts("PASS: PPR header, geometry, SFO profile, identity, exact owner-only edit; malformed data rejected");
 return 0;
}
