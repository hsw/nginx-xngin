/*
 * Shared support for the module's libFuzzer harnesses: an nginx log that
 * goes to /dev/null, a cycle for ngx_cycle->log, page size and cached
 * time, and the print mode the differential drivers read.
 */

#ifndef _FZ_COMMON_H_INCLUDED_
#define _FZ_COMMON_H_INCLUDED_

#include <ngx_config.h>
#include <ngx_core.h>


/* set once by fz_init(): XNGIN_FUZZ_PRINT=1 in the environment */
extern int  fz_print;

void fz_init(void);
ngx_pool_t *fz_pool(void);

/*
 * An exact-size heap copy of the input, so ASan's redzone sits right
 * after the last byte (libFuzzer's own buffer may be larger).
 */
u_char *fz_copy(const uint8_t *data, size_t size);

/* print mode: "<input hex>\t<result>\n" on stdout */
void fz_print_result(const uint8_t *data, size_t size, const char *res,
    size_t len);

#endif /* _FZ_COMMON_H_INCLUDED_ */
