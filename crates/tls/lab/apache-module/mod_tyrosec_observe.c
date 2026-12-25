/* PROTOTYPE (lab only, not shipped): pure observer module for Apache 2.4.
 * Sends one datagram per request (request line, headers, first 16 KiB of the body, status) to a Unix datagram socket.
 * Fail-open by construction: non-blocking send, errors ignored, no state shared between requests/threads, never returns
 * anything but DECLINED/OK for the filter pass-through.
 * build: apxs -c mod_tyrosec_observe.c   load: LoadModule tyrosec_observe_module .../mod_tyrosec_observe.so */
#include "httpd.h"
#include "http_config.h"
#include "http_core.h"
#include "http_log.h"
#include "http_protocol.h"
#include "http_request.h"
#include "util_filter.h"
#include "apr_strings.h"
#include "apr_buckets.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>

#define SOCK_PATH "/run/tyrosec/observe.sock"
#define BODY_MAX 16384
#define DG_MAX 60000

module AP_MODULE_DECLARE_DATA tyrosec_observe_module;

static int sock_fd = -1;
static ap_filter_rec_t *body_filter;

typedef struct { apr_size_t n; char buf[BODY_MAX]; } body_ctx;

static void send_dg(const char *p, apr_size_t n)
{
    struct sockaddr_un a;
    if (sock_fd < 0) return;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, SOCK_PATH, sizeof(a.sun_path) - 1);
    if (n > DG_MAX) n = DG_MAX;
    (void)sendto(sock_fd, p, n, MSG_DONTWAIT | MSG_NOSIGNAL, (struct sockaddr *)&a, sizeof(a)); /* result ignored: fail-open */
}

static apr_status_t child_cleanup(void *d) { (void)d; if (sock_fd >= 0) close(sock_fd); sock_fd = -1; return APR_SUCCESS; }

static void child_init(apr_pool_t *p, server_rec *s)
{
    (void)s;
    sock_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0); /* per child process, after fork */
    apr_pool_cleanup_register(p, NULL, child_cleanup, apr_pool_cleanup_null);
}

static int hdr_cb(void *rec, const char *k, const char *v)
{
    char **cur = rec; /* cur[0] = write pointer, cur[1] = end */
    int n = apr_snprintf(cur[0], cur[1] - cur[0], "%s: %s\n", k, v);
    if (n > 0 && cur[0] + n < cur[1]) cur[0] += n;
    return 1;
}

static apr_status_t body_in(ap_filter_t *f, apr_bucket_brigade *bb, ap_input_mode_t mode, apr_read_type_e block, apr_off_t readbytes)
{
    apr_status_t rv = ap_get_brigade(f->next, bb, mode, block, readbytes);
    body_ctx *c = f->ctx;
    if (rv == APR_SUCCESS && c) {
        apr_bucket *b;
        for (b = APR_BRIGADE_FIRST(bb); b != APR_BRIGADE_SENTINEL(bb) && c->n < BODY_MAX; b = APR_BUCKET_NEXT(b)) {
            const char *d; apr_size_t l;
            if (APR_BUCKET_IS_METADATA(b)) continue;
            if (apr_bucket_read(b, &d, &l, APR_BLOCK_READ) == APR_SUCCESS) { /* already-read data buckets only in practice */
                if (l > BODY_MAX - c->n) l = BODY_MAX - c->n;
                memcpy(c->buf + c->n, d, l); c->n += l;
            }
        }
    }
    return rv; /* the data itself is never touched */
}

static int post_read(request_rec *r)
{
    body_ctx *c = apr_palloc(r->pool, sizeof(*c));
    c->n = 0;
    ap_set_module_config(r->request_config, &tyrosec_observe_module, c);
    ap_add_input_filter_handle(body_filter, c, r, r->connection);
    return DECLINED;
}

static int log_tx(request_rec *r)
{
    body_ctx *c = ap_get_module_config(r->request_config, &tyrosec_observe_module);
    char *buf = apr_palloc(r->pool, 16384 + (c ? c->n : 0) + 256);
    char *cur[2];
    int n = apr_snprintf(buf, 512, "%s %s %d %s\n", r->useragent_ip ? r->useragent_ip : r->connection->client_ip, r->server->server_hostname, r->status, r->the_request);
    cur[0] = buf + n; cur[1] = buf + 16384;
    apr_table_do(hdr_cb, cur, r->headers_in, NULL);
    n = cur[0] - buf;
    if (c && c->n) { memcpy(buf + n, "\n", 1); memcpy(buf + n + 1, c->buf, c->n); n += 1 + c->n; }
    send_dg(buf, n);
    return DECLINED;
}

static void hooks(apr_pool_t *p)
{
    (void)p;
    body_filter = ap_register_input_filter("TYROSEC_OBS", body_in, NULL, AP_FTYPE_RESOURCE);
    ap_hook_child_init(child_init, NULL, NULL, APR_HOOK_MIDDLE);
    ap_hook_post_read_request(post_read, NULL, NULL, APR_HOOK_REALLY_FIRST);
    ap_hook_log_transaction(log_tx, NULL, NULL, APR_HOOK_FIRST);
}

module AP_MODULE_DECLARE_DATA tyrosec_observe_module = { STANDARD20_MODULE_STUFF, NULL, NULL, NULL, NULL, NULL, hooks };
