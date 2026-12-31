/* SPDX-License-Identifier: GPL-3.0-or-later
 * Strict PPR profile; independent implementation based on Garlic metadata-layout
 * evidence. Restrict to 64 KiB images; no speculative parsing or key fallback.
 */
#ifndef SP_PPR_LAYOUT
#define SP_PPR_LAYOUT
#define PPR_HEAD 0x8c00u
static bool ppr_header(const unsigned char *h,size_t n,uint64_t size){
 if(n<PPR_HEAD||le64(h)!=2||le64(h+8)!=20130315||le32(h+0x20)!=65536||
    le16(h+0x1c)!=13||le32(h+0x24)!=1||le32(h+0x368)!=0||
    size%65536||le64(h+0x38)!=size/65536||size/65536<2||
    memcmp(h+0x800,"pfsSKKey",8))return false;
 for(size_t i=0xc00;i<PPR_HEAD;i++)if(h[i])return false;
 return true;
}
static bool ppr_text(const unsigned char *s,size_t n,const char *key,const char *value){
 struct field f;size_t len=strlen(value);
 return fields(s,n,key,&f)&&f.found&&(f.len==len||(f.len==len+1&&!s[f.offset+len]))&&!memcmp(s+f.offset,value,len);
}
static bool ppr_identity(const unsigned char *s,size_t n,const char *title,const char *slot,uint64_t aid,uint32_t uid){
 struct owner o;
 return !strncmp(slot,"sdimg_",6)&&owner_fields(s,n,&o)&&ppr_text(s,n,"TITLE_ID",title)&&
        ppr_text(s,n,"SAVEDATA_DIRECTORY",slot+6)&&o.aid_value==aid&&o.uid_value==uid;
}
static bool ppr_sfo(const unsigned char *s,size_t n,uint64_t size){
 if(n<20||n>0x8000||memcmp(s,"\0PSF",4)||le32(s+4)!=0x101)return false;
 uint32_t k=le32(s+8),d=le32(s+12),c=le32(s+16);
 if(!c||c>256||20+(uint64_t)c*16>k||k>=d||d>n)return false;
 // Every named field has unique key and nonoverlapping value storage.
 for(uint32_t i=0;i<c;i++){
  const unsigned char *a=s+20+i*16;uint64_t ak=(uint64_t)k+le16(a),av=(uint64_t)d+le32(a+12);uint32_t al=le32(a+4),ac=le32(a+8);
  if(ak>=d||!memchr(s+ak,0,d-ak)||av>n||ac>n-av||al>ac||!s[ak])return false;
  const char *name=(const char*)s+ak;uint16_t format=le16(a+2);
  if((!strcmp(name,"FORMAT")||!strcmp(name,"TITLE_ID")||!strcmp(name,"SAVEDATA_DIRECTORY"))&&format!=0x0204)return false;
  if((!strcmp(name,"SAVEDATA_BLOCKS")||!strcmp(name,"SYSTEM_BLOCKS"))&&format!=0x0004&&format!=0x0404)return false;
  for(uint32_t j=0;j<i;j++){
   const unsigned char *b=s+20+j*16;uint64_t bk=(uint64_t)k+le16(b),bv=(uint64_t)d+le32(b+12);uint32_t bc=le32(b+8);
   if(!strcmp((const char*)s+ak,(const char*)s+bk)||(ac&&bc&&av<bv+bc&&bv<av+ac))return false;
  }
 }
 struct field f,blocks,system;
 if(!fields(s,n,"FORMAT",&f)||!f.found||!(f.len==3||f.len==4)||memcmp(s+f.offset,"ppr",3)||(f.len==4&&s[f.offset+3]))return false;
 if(!fields(s,n,"SAVEDATA_BLOCKS",&blocks)||!blocks.found||(blocks.len!=4&&blocks.len!=8)||
    !fields(s,n,"SYSTEM_BLOCKS",&system)||!system.found||(system.len!=4&&system.len!=8))return false;
 uint64_t b=blocks.len==4?le32(s+blocks.offset):le64(s+blocks.offset), z=system.len==4?le32(s+system.offset):le64(s+system.offset);
 return size%65536==0&&b==size/65536&&z==0;
}
#endif
