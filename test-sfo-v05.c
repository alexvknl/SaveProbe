/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <assert.h>
#include <stdio.h>
#include "sfo-v05.h"
int main(void){
    unsigned char s[256]={0};memcpy(s,"\0PSF",4);set32(s+8,84);set32(s+12,160);set32(s+16,4);
    const char *names[]={"TITLE_ID","SAVEDATA_DIRECTORY","ACCOUNT_ID","USER_ID"};unsigned lens[]={10,17,8,4},pos[]={0,16,40,52};size_t k=0;
    for(unsigned i=0;i<4;i++){unsigned char *e=s+20+16*i;e[0]=(unsigned char)k;set32(e+4,lens[i]);set32(e+8,lens[i]);set32(e+12,pos[i]);memcpy(s+84+k,names[i],strlen(names[i])+1);k+=strlen(names[i])+1;}
    memcpy(s+160,"PPSA38500",10);memcpy(s+176,"TEST_SLOT_000008",16);set64(s+200,0x1111222233334444ull);set32(s+212,0x00001001);
    assert(has_text(s,sizeof(s),"TITLE_ID","PPSA38500"));assert(has_text(s,sizeof(s),"SAVEDATA_DIRECTORY","TEST_SLOT_000008"));
    unsigned char before[256];memcpy(before,s,sizeof(s));struct owner o;assert(owner_fields(s,sizeof(s),&o));assert(!resign_owner(s,sizeof(s),0,0,1,1));assert(!memcmp(s,before,sizeof(s)));
    assert(resign_owner(s,sizeof(s),0x1111222233334444ull,0x00001001,0x5555666677778888ull,0x00001002));
    assert(owner_fields(s,sizeof(s),&o));assert(o.aid_value==0x5555666677778888ull&&o.uid_value==0x00001002);
    for(size_t i=0;i<sizeof(s);i++)if(!(i>=200&&i<208)&&!(i>=212&&i<216))assert(s[i]==before[i]);
    assert(!owner_fields(s,170,&o));set32(s+16,999);assert(!owner_fields(s,sizeof(s),&o));
    puts("PASS: bounded SFO fields, owner validation and exact owner-only patch");
}
