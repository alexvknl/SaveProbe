/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef SFO_V05_H
#define SFO_V05_H
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
static inline uint16_t le16(const unsigned char *p){return (uint16_t)p[0]|((uint16_t)p[1]<<8);}
static inline uint32_t le32(const unsigned char *p){return (uint32_t)le16(p)|((uint32_t)le16(p+2)<<16);}
static inline uint64_t le64(const unsigned char *p){return (uint64_t)le32(p)|((uint64_t)le32(p+4)<<32);}
static inline void set32(unsigned char *p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(unsigned char)(v>>(i*8));}
static inline void set64(unsigned char *p,uint64_t v){for(unsigned i=0;i<8;i++)p[i]=(unsigned char)(v>>(i*8));}
struct field {size_t offset,len;bool found;};
static inline bool fields(const unsigned char *s,size_t n,const char *name,struct field *f){
    *f=(struct field){0};if(n<20||memcmp(s,"\0PSF",4))return false;
    uint32_t keys=le32(s+8),data=le32(s+12),count=le32(s+16);
    if(!count||count>(n-20)/16||keys<20+(uint64_t)count*16||keys>=data||data>n)return false;
    for(uint32_t i=0;i<count;i++){
        const unsigned char *e=s+20+i*16;uint64_t k=(uint64_t)keys+le16(e),v=(uint64_t)data+le32(e+12);uint32_t len=le32(e+4),cap=le32(e+8);
        if(k>=data||!memchr(s+k,0,data-k)||len>cap||v>n||cap>n-v)return false;
        if(!strcmp((const char*)s+k,name)){if(f->found)return false;f->found=true;f->offset=(size_t)v;f->len=len;}
    }return true;
}
static inline bool has_text(const unsigned char *s,size_t n,const char *key,const char *value){struct field f;size_t len=strlen(value);return fields(s,n,key,&f)&&f.found&&f.len>=len+1&&!memcmp(s+f.offset,value,len)&&s[f.offset+len]==0;}
struct owner{size_t aid,uid;uint64_t aid_value;uint32_t uid_value;};
static inline bool owner_fields(const unsigned char *s,size_t n,struct owner *o){
    struct field a,u;
    if(!fields(s,n,"ACCOUNT_ID",&a)||!a.found||a.len<8||!fields(s,n,"USER_ID",&u))return false;
    if(u.found){if(u.len<4)return false;}else{if(!fields(s,n,"PARAMS",&u)||!u.found||u.len<8)return false;u.offset+=4;}
    if((a.offset<u.offset+4)&&(u.offset<a.offset+8))return false;
    *o=(struct owner){.aid=a.offset,.uid=u.offset,.aid_value=le64(s+a.offset),.uid_value=le32(s+u.offset)};return true;
}
static inline bool resign_owner(unsigned char *s,size_t n,uint64_t from_aid,uint32_t from_uid,uint64_t to_aid,uint32_t to_uid){struct owner o;if(!owner_fields(s,n,&o)||o.aid_value!=from_aid||o.uid_value!=from_uid)return false;set64(s+o.aid,to_aid);set32(s+o.uid,to_uid);return owner_fields(s,n,&o)&&o.aid_value==to_aid&&o.uid_value==to_uid;}
#endif
