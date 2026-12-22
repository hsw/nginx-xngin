#ifndef _NGX_HTTP_XNGIN_QUIC_H_INCLUDED_
#define _NGX_HTTP_XNGIN_QUIC_H_INCLUDED_

#include "ngx_http_xngin_module.h"


/* c->quic and ls->quic exist in every --with-compat build of nginx 1.25+,
   and the module signature does not tell a build with HTTP/3 from one
   without: a module built without it can be loaded by an nginx that has
   it.  Code that reads these fields goes under XNGIN_QUIC, never under
   NGX_QUIC or NGX_HTTP_V3, and must not call ngx_quic_*() or
   ngx_http_v3_*(): an nginx without HTTP/3 does not have them */
#if (NGX_QUIC || (NGX_COMPAT && XNGIN_NGX_API >= 1025000))
#include <ngx_event_quic.h>
#define XNGIN_QUIC  1
#endif


#endif /* _NGX_HTTP_XNGIN_QUIC_H_INCLUDED_ */
