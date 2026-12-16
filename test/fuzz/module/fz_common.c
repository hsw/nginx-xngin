/*
 * Harness support plus the four symbols the nginx core objects take
 * from objs/src/core/nginx.o, which is left out of the link: it holds
 * main(), and libFuzzer brings its own.
 */

#include "fz_common.h"

#include <fcntl.h>


int  fz_print;

static ngx_log_t        fz_log;
static ngx_open_file_t  fz_file;
static ngx_cycle_t      fz_cycle;


/*
 * The tree's core objects are built with recoverable UBSan checks
 * (-fsanitize=undefined alone): a report from nginx code a parser calls
 * would only print and let the run pass.  Halt on it, as the harness's
 * own -fno-sanitize-recover does.
 */
const char *
__ubsan_default_options(void)
{
    return "halt_on_error=1:print_stacktrace=1";
}


/* nginx.o stand-ins: nothing in a harness reaches them */

ngx_module_t  ngx_core_module;


char **
ngx_set_environment(ngx_cycle_t *cycle, ngx_uint_t *last)
{
    return NULL;
}


ngx_pid_t
ngx_exec_new_binary(ngx_cycle_t *cycle, char *const *argv)
{
    return NGX_INVALID_PID;
}


ngx_cpuset_t *
ngx_get_cpu_affinity(ngx_uint_t n)
{
    return NULL;
}


void
fz_init(void)
{
    static int   done;
    ngx_uint_t   n;
    const char  *p;

    if (done) {
        return;
    }

    done = 1;

    ngx_pagesize = getpagesize();
    ngx_cacheline_size = NGX_CPU_CACHE_LINE;
    for (n = ngx_pagesize; n >>= 1; ngx_pagesize_shift++) { /* void */ }
    ngx_ncpu = 1;

    ngx_time_init();

    fz_file.fd = open("/dev/null", O_WRONLY);
    fz_log.file = &fz_file;
    fz_log.log_level = NGX_LOG_DEBUG_ALL | NGX_LOG_DEBUG;   /* run the
                                                             format code */
    fz_cycle.log = &fz_log;
    ngx_cycle = &fz_cycle;

    p = getenv("XNGIN_FUZZ_PRINT");
    fz_print = (p != NULL && p[0] == '1');

    if (fz_print) {
        setvbuf(stdout, NULL, _IOLBF, 0);
    }
}


ngx_pool_t *
fz_pool(void)
{
    ngx_pool_t  *pool;

    pool = ngx_create_pool(1024, &fz_log);
    if (pool == NULL) {
        abort();
    }

    return pool;
}


u_char *
fz_copy(const uint8_t *data, size_t size)
{
    u_char  *p;

    p = malloc(size ? size : 1);
    if (p == NULL) {
        abort();
    }

    if (size) {
        memcpy(p, data, size);
    }

    return p;
}


void
fz_print_result(const uint8_t *data, size_t size, const char *res,
    size_t len)
{
    size_t  i;

    for (i = 0; i < size; i++) {
        printf("%02x", data[i]);
    }

    printf("\t%.*s\n", (int) len, res);
}
