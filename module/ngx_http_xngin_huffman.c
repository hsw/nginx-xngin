/*
 * HPACK/QPACK Huffman coding (RFC 7541 Appendix B).  Only lengths are
 * needed by the fingerprint parsers: raw strings need their would-be
 * coded length, coded strings need their decoded byte count.  The coded
 * side still validates the bitstream — EOS must not appear and the end
 * padding is a prefix of it, hence at most seven one bits.
 */

#include "ngx_http_xngin_module.h"


typedef struct {
    uint32_t  code;
    u_char    len;
} ngx_http_xngin_huff_sym_t;


typedef struct {
    int16_t  child[2];
    int16_t  sym;
} ngx_http_xngin_huff_node_t;


static const ngx_http_xngin_huff_sym_t ngx_http_xngin_huff_tab[257] = {
    { 0x00001ff8, 13 },
    { 0x007fffd8, 23 },
    { 0x0fffffe2, 28 },
    { 0x0fffffe3, 28 },
    { 0x0fffffe4, 28 },
    { 0x0fffffe5, 28 },
    { 0x0fffffe6, 28 },
    { 0x0fffffe7, 28 },
    { 0x0fffffe8, 28 },
    { 0x00ffffea, 24 },
    { 0x3ffffffc, 30 },
    { 0x0fffffe9, 28 },
    { 0x0fffffea, 28 },
    { 0x3ffffffd, 30 },
    { 0x0fffffeb, 28 },
    { 0x0fffffec, 28 },
    { 0x0fffffed, 28 },
    { 0x0fffffee, 28 },
    { 0x0fffffef, 28 },
    { 0x0ffffff0, 28 },
    { 0x0ffffff1, 28 },
    { 0x0ffffff2, 28 },
    { 0x3ffffffe, 30 },
    { 0x0ffffff3, 28 },
    { 0x0ffffff4, 28 },
    { 0x0ffffff5, 28 },
    { 0x0ffffff6, 28 },
    { 0x0ffffff7, 28 },
    { 0x0ffffff8, 28 },
    { 0x0ffffff9, 28 },
    { 0x0ffffffa, 28 },
    { 0x0ffffffb, 28 },
    { 0x00000014, 6 },
    { 0x000003f8, 10 },
    { 0x000003f9, 10 },
    { 0x00000ffa, 12 },
    { 0x00001ff9, 13 },
    { 0x00000015, 6 },
    { 0x000000f8, 8 },
    { 0x000007fa, 11 },
    { 0x000003fa, 10 },
    { 0x000003fb, 10 },
    { 0x000000f9, 8 },
    { 0x000007fb, 11 },
    { 0x000000fa, 8 },
    { 0x00000016, 6 },
    { 0x00000017, 6 },
    { 0x00000018, 6 },
    { 0x00000000, 5 },
    { 0x00000001, 5 },
    { 0x00000002, 5 },
    { 0x00000019, 6 },
    { 0x0000001a, 6 },
    { 0x0000001b, 6 },
    { 0x0000001c, 6 },
    { 0x0000001d, 6 },
    { 0x0000001e, 6 },
    { 0x0000001f, 6 },
    { 0x0000005c, 7 },
    { 0x000000fb, 8 },
    { 0x00007ffc, 15 },
    { 0x00000020, 6 },
    { 0x00000ffb, 12 },
    { 0x000003fc, 10 },
    { 0x00001ffa, 13 },
    { 0x00000021, 6 },
    { 0x0000005d, 7 },
    { 0x0000005e, 7 },
    { 0x0000005f, 7 },
    { 0x00000060, 7 },
    { 0x00000061, 7 },
    { 0x00000062, 7 },
    { 0x00000063, 7 },
    { 0x00000064, 7 },
    { 0x00000065, 7 },
    { 0x00000066, 7 },
    { 0x00000067, 7 },
    { 0x00000068, 7 },
    { 0x00000069, 7 },
    { 0x0000006a, 7 },
    { 0x0000006b, 7 },
    { 0x0000006c, 7 },
    { 0x0000006d, 7 },
    { 0x0000006e, 7 },
    { 0x0000006f, 7 },
    { 0x00000070, 7 },
    { 0x00000071, 7 },
    { 0x00000072, 7 },
    { 0x000000fc, 8 },
    { 0x00000073, 7 },
    { 0x000000fd, 8 },
    { 0x00001ffb, 13 },
    { 0x0007fff0, 19 },
    { 0x00001ffc, 13 },
    { 0x00003ffc, 14 },
    { 0x00000022, 6 },
    { 0x00007ffd, 15 },
    { 0x00000003, 5 },
    { 0x00000023, 6 },
    { 0x00000004, 5 },
    { 0x00000024, 6 },
    { 0x00000005, 5 },
    { 0x00000025, 6 },
    { 0x00000026, 6 },
    { 0x00000027, 6 },
    { 0x00000006, 5 },
    { 0x00000074, 7 },
    { 0x00000075, 7 },
    { 0x00000028, 6 },
    { 0x00000029, 6 },
    { 0x0000002a, 6 },
    { 0x00000007, 5 },
    { 0x0000002b, 6 },
    { 0x00000076, 7 },
    { 0x0000002c, 6 },
    { 0x00000008, 5 },
    { 0x00000009, 5 },
    { 0x0000002d, 6 },
    { 0x00000077, 7 },
    { 0x00000078, 7 },
    { 0x00000079, 7 },
    { 0x0000007a, 7 },
    { 0x0000007b, 7 },
    { 0x00007ffe, 15 },
    { 0x000007fc, 11 },
    { 0x00003ffd, 14 },
    { 0x00001ffd, 13 },
    { 0x0ffffffc, 28 },
    { 0x000fffe6, 20 },
    { 0x003fffd2, 22 },
    { 0x000fffe7, 20 },
    { 0x000fffe8, 20 },
    { 0x003fffd3, 22 },
    { 0x003fffd4, 22 },
    { 0x003fffd5, 22 },
    { 0x007fffd9, 23 },
    { 0x003fffd6, 22 },
    { 0x007fffda, 23 },
    { 0x007fffdb, 23 },
    { 0x007fffdc, 23 },
    { 0x007fffdd, 23 },
    { 0x007fffde, 23 },
    { 0x00ffffeb, 24 },
    { 0x007fffdf, 23 },
    { 0x00ffffec, 24 },
    { 0x00ffffed, 24 },
    { 0x003fffd7, 22 },
    { 0x007fffe0, 23 },
    { 0x00ffffee, 24 },
    { 0x007fffe1, 23 },
    { 0x007fffe2, 23 },
    { 0x007fffe3, 23 },
    { 0x007fffe4, 23 },
    { 0x001fffdc, 21 },
    { 0x003fffd8, 22 },
    { 0x007fffe5, 23 },
    { 0x003fffd9, 22 },
    { 0x007fffe6, 23 },
    { 0x007fffe7, 23 },
    { 0x00ffffef, 24 },
    { 0x003fffda, 22 },
    { 0x001fffdd, 21 },
    { 0x000fffe9, 20 },
    { 0x003fffdb, 22 },
    { 0x003fffdc, 22 },
    { 0x007fffe8, 23 },
    { 0x007fffe9, 23 },
    { 0x001fffde, 21 },
    { 0x007fffea, 23 },
    { 0x003fffdd, 22 },
    { 0x003fffde, 22 },
    { 0x00fffff0, 24 },
    { 0x001fffdf, 21 },
    { 0x003fffdf, 22 },
    { 0x007fffeb, 23 },
    { 0x007fffec, 23 },
    { 0x001fffe0, 21 },
    { 0x001fffe1, 21 },
    { 0x003fffe0, 22 },
    { 0x001fffe2, 21 },
    { 0x007fffed, 23 },
    { 0x003fffe1, 22 },
    { 0x007fffee, 23 },
    { 0x007fffef, 23 },
    { 0x000fffea, 20 },
    { 0x003fffe2, 22 },
    { 0x003fffe3, 22 },
    { 0x003fffe4, 22 },
    { 0x007ffff0, 23 },
    { 0x003fffe5, 22 },
    { 0x003fffe6, 22 },
    { 0x007ffff1, 23 },
    { 0x03ffffe0, 26 },
    { 0x03ffffe1, 26 },
    { 0x000fffeb, 20 },
    { 0x0007fff1, 19 },
    { 0x003fffe7, 22 },
    { 0x007ffff2, 23 },
    { 0x003fffe8, 22 },
    { 0x01ffffec, 25 },
    { 0x03ffffe2, 26 },
    { 0x03ffffe3, 26 },
    { 0x03ffffe4, 26 },
    { 0x07ffffde, 27 },
    { 0x07ffffdf, 27 },
    { 0x03ffffe5, 26 },
    { 0x00fffff1, 24 },
    { 0x01ffffed, 25 },
    { 0x0007fff2, 19 },
    { 0x001fffe3, 21 },
    { 0x03ffffe6, 26 },
    { 0x07ffffe0, 27 },
    { 0x07ffffe1, 27 },
    { 0x03ffffe7, 26 },
    { 0x07ffffe2, 27 },
    { 0x00fffff2, 24 },
    { 0x001fffe4, 21 },
    { 0x001fffe5, 21 },
    { 0x03ffffe8, 26 },
    { 0x03ffffe9, 26 },
    { 0x0ffffffd, 28 },
    { 0x07ffffe3, 27 },
    { 0x07ffffe4, 27 },
    { 0x07ffffe5, 27 },
    { 0x000fffec, 20 },
    { 0x00fffff3, 24 },
    { 0x000fffed, 20 },
    { 0x001fffe6, 21 },
    { 0x003fffe9, 22 },
    { 0x001fffe7, 21 },
    { 0x001fffe8, 21 },
    { 0x007ffff3, 23 },
    { 0x003fffea, 22 },
    { 0x003fffeb, 22 },
    { 0x01ffffee, 25 },
    { 0x01ffffef, 25 },
    { 0x00fffff4, 24 },
    { 0x00fffff5, 24 },
    { 0x03ffffea, 26 },
    { 0x007ffff4, 23 },
    { 0x03ffffeb, 26 },
    { 0x07ffffe6, 27 },
    { 0x03ffffec, 26 },
    { 0x03ffffed, 26 },
    { 0x07ffffe7, 27 },
    { 0x07ffffe8, 27 },
    { 0x07ffffe9, 27 },
    { 0x07ffffea, 27 },
    { 0x07ffffeb, 27 },
    { 0x0ffffffe, 28 },
    { 0x07ffffec, 27 },
    { 0x07ffffed, 27 },
    { 0x07ffffee, 27 },
    { 0x07ffffef, 27 },
    { 0x07fffff0, 27 },
    { 0x03ffffee, 26 },
    { 0x3fffffff, 30 }
};


/* a prefix tree with 257 leaves is full: 256 internal nodes plus root
   and leaves = 513 nodes */
static ngx_http_xngin_huff_node_t ngx_http_xngin_huff_nodes[513];
static ngx_uint_t ngx_http_xngin_huff_nnodes;
static ngx_uint_t ngx_http_xngin_huff_ready;


static void
ngx_http_xngin_huff_init(void)
{
    size_t    i;
    unsigned  bit, idx;
    int16_t   cur, next;

    if (ngx_http_xngin_huff_ready) {
        return;
    }

    for (i = 0; i < sizeof(ngx_http_xngin_huff_nodes)
                    / sizeof(ngx_http_xngin_huff_nodes[0]); i++)
    {
        ngx_http_xngin_huff_nodes[i].child[0] = -1;
        ngx_http_xngin_huff_nodes[i].child[1] = -1;
        ngx_http_xngin_huff_nodes[i].sym = -1;
    }

    ngx_http_xngin_huff_nnodes = 1;

    for (i = 0; i < 257; i++) {
        cur = 0;
        for (bit = ngx_http_xngin_huff_tab[i].len; bit > 0; bit--) {
            idx = (ngx_http_xngin_huff_tab[i].code >> (bit - 1)) & 1;
            next = ngx_http_xngin_huff_nodes[cur].child[idx];
            if (next < 0) {
                if (ngx_http_xngin_huff_nnodes
                    >= sizeof(ngx_http_xngin_huff_nodes)
                       / sizeof(ngx_http_xngin_huff_nodes[0]))
                {
                    return;
                }
                next = (int16_t) ngx_http_xngin_huff_nnodes++;
                ngx_http_xngin_huff_nodes[cur].child[idx] = next;
            }
            cur = next;
        }
        ngx_http_xngin_huff_nodes[cur].sym = (int16_t) i;
    }

    ngx_http_xngin_huff_ready = 1;
}


size_t
ngx_http_xngin_hpack_huffman_encode_len(u_char *src, size_t len)
{
    size_t  i, bits;

    bits = 0;
    for (i = 0; i < len; i++) {
        bits += ngx_http_xngin_huff_tab[src[i]].len;
    }

    return (bits + 7) / 8;
}


ngx_int_t
ngx_http_xngin_hpack_huffman_decode_len(u_char *src, size_t len,
    size_t *out)
{
    size_t    i, raw;
    int       bitpos;
    unsigned  bit, depth, ones;
    int16_t   cur;

    ngx_http_xngin_huff_init();

    if (!ngx_http_xngin_huff_ready) {
        return NGX_ERROR;
    }

    raw = 0;
    cur = 0;
    depth = 0;
    ones = 1;

    for (i = 0; i < len; i++) {
        for (bitpos = 7; bitpos >= 0; bitpos--) {
            bit = (src[i] >> bitpos) & 1;
            cur = ngx_http_xngin_huff_nodes[cur].child[bit];
            if (cur < 0) {
                return NGX_ERROR;
            }

            depth++;
            ones = ones && bit;

            if (ngx_http_xngin_huff_nodes[cur].sym >= 0) {
                if (ngx_http_xngin_huff_nodes[cur].sym == 256) {
                    return NGX_ERROR;
                }
                raw++;
                cur = 0;
                depth = 0;
                ones = 1;
            }
        }
    }

    /* trailing bits are padding: a strict prefix of the all-ones EOS
       code, so no zeroes and never a whole octet */
    if (depth && (depth > 7 || !ones)) {
        return NGX_ERROR;
    }

    *out = raw;
    return NGX_OK;
}


#if (XNGIN_FUZZ)

/* test/fuzz/module/fuzz_h2fp.c: the code of symbol `sym` (0-256), for
   the harness's encoder */
void
ngx_http_xngin_fuzz_huff_code(ngx_uint_t sym, uint32_t *code, ngx_uint_t *len)
{
    *code = ngx_http_xngin_huff_tab[sym].code;
    *len = ngx_http_xngin_huff_tab[sym].len;
}

#endif
