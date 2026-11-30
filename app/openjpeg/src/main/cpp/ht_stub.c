/*
 * OpenJPEG's decoder for the high throughput code-blocks of HTJ2K (ht_dec.c, about 2000 lines of the library) is left out of
 * this build: no passport's picture uses it, and a face decoder that reads files from a chip should not carry code for
 * formats it never needs. t1.c calls this function, and only this one, for a code-block that says it is an HT code-block;
 * the answer here is that it cannot be decoded, which ends the decoding of that picture and the picture is refused.
 * Same signature as in t1.c; nothing else of ht_dec.c is referred to from the rest of the library.
 */
#include "opj_includes.h"

OPJ_BOOL opj_t1_ht_decode_cblk(opj_t1_t *t1,
                               opj_tcd_cblk_dec_t *cblk,
                               OPJ_UINT32 orient,
                               OPJ_UINT32 roishift,
                               OPJ_UINT32 cblksty,
                               opj_event_mgr_t *p_manager,
                               opj_mutex_t *p_manager_mutex,
                               OPJ_BOOL check_pterm)
{
    (void)t1;
    (void)cblk;
    (void)orient;
    (void)roishift;
    (void)cblksty;
    (void)p_manager;
    (void)p_manager_mutex;
    (void)check_pterm;
    return OPJ_FALSE;
}
