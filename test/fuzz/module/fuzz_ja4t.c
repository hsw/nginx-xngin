/*
 * JA4T harness: ngx_http_xngin_ja4t_parse() over a raw saved SYN
 * (IPv4 or IPv6 header, IPv6 extension headers, TCP header + options),
 * the bytes TCP_SAVED_SYN hands the module.
 *
 * Beyond ASan/UBSan it checks the result's shape: NGX_DECLINED leaves
 * an empty string, NGX_OK gives "<window>_<kinds>_<mss>_<wscale>" made
 * of digits, '-' and exactly three '_', inside the parser's buffer.
 * With XNGIN_FUZZ_PRINT=1 each input prints "<hex>\t<ja4t or NONE>",
 * which ja4t_diff.py compares with test/harness/ja4t.py.
 */

#include "fz_common.h"
#include "ngx_http_xngin_module.h"


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    size_t       i, us;
    u_char      *pkt;
    ngx_int_t    rc;
    ngx_str_t    out;
    ngx_pool_t  *pool;

    fz_init();

    pkt = fz_copy(data, size);
    pool = fz_pool();

    rc = ngx_http_xngin_ja4t_parse(pkt, size, pool, &out);

    switch (rc) {

    case NGX_DECLINED:
        if (out.len != 0 || out.data != NULL) {
            abort();
        }
        break;

    case NGX_OK:
        if (out.len == 0 || out.len > XNAP_JA4T_CAP || out.data == NULL) {
            abort();
        }

        us = 0;

        for (i = 0; i < out.len; i++) {
            if (out.data[i] == '_') {
                us++;

            } else if (out.data[i] != '-'
                       && (out.data[i] < '0' || out.data[i] > '9'))
            {
                abort();
            }
        }

        if (us != 3) {
            abort();
        }

        break;

    default:
        abort();   /* NGX_ERROR: a 1 KB pool never fails this alloc */
    }

    if (fz_print) {
        if (rc == NGX_OK) {
            fz_print_result(data, size, (char *) out.data, out.len);

        } else {
            fz_print_result(data, size, "NONE", 4);
        }
    }

    ngx_destroy_pool(pool);
    free(pkt);

    return 0;
}
