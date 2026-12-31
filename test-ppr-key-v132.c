#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include "ppr-key-v132.h"
int main(void){
 unsigned char key[32]={0};
 assert(ppr_key_result(0,0,0,0xffffffcb,key)==2);
 assert(!ppr_key_result(0,0,0,0,key));
 assert(!ppr_key_result(-1,0,0,0xffffffcb,key));
 assert(!ppr_key_result(0,3,0,0xffffffcb,key));
 assert(!ppr_key_result(0,0,-1,0xffffffcb,key));
 assert(!ppr_key_result(1,0,0,0xffffffcb,key));
 key[12]=1;assert(ppr_key_result(0,0,0,0,key)==1);
 assert(!ppr_key_result(-1,0,0,0,key));
 puts("PASS: PPR native candidate policy (8 cases)");
}
