/* SPDX-License-Identifier: GPL-3.0-or-later
 * The native mount, not ioctl transport success, decides whether the returned
 * candidate is usable. Permit only the exact empty-output status observed on
 * the existing strict PPR route. Never substitute or synthesize key material.
 */
#ifndef SP_PPR_KEY_V132
#define SP_PPR_KEY_V132
static int ppr_key_result(int rc, int error, int closed, uint32_t operation,
                          const unsigned char result[32]) {
    if(rc<0||error||closed)return 0;
    unsigned any=0;
    for(size_t i=0;i<32;i++)any|=result[i];
    if(any)return 1;
    return rc==0&&operation==UINT32_C(0xffffffcb)?2:0;
}
#endif
