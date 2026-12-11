/* Separate counter-only pass. dyld bindings only: internal libc calls,
 * libsyscall internals, direct syscalls, event polling, stdio's private calls,
 * and inlined copies are not covered. */
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

static _Atomic uint64_t calls[6];

void solaris_bench_read_counts(uint64_t *result)
{
    for (size_t i = 0; i < sizeof(calls) / sizeof(*calls); ++i)
        result[i] = atomic_load_explicit(&calls[i], memory_order_relaxed);
}

#define INTERPOSE_ADD(fn, result, params, args, index, increment, vector) \
    static result bench_##fn params { \
        atomic_fetch_add_explicit(&calls[index], increment, memory_order_relaxed); \
        if (vector) atomic_fetch_add_explicit(&calls[3], 1, memory_order_relaxed); \
        return fn args; \
    } \
    __attribute__((used, section("__DATA,__interpose"))) \
    static const struct { __typeof__(&fn) replacement, target; } entry_##fn = {bench_##fn, fn}

#define INTERPOSE(fn, result, params, args, index, vector) \
    INTERPOSE_ADD(fn, result, params, args, index, 1, vector)

INTERPOSE_ADD(memcpy, void *, (void *dst, const void *src, size_t n), (dst, src, n), 4, n, 0);
INTERPOSE_ADD(memmove, void *, (void *dst, const void *src, size_t n), (dst, src, n), 5, n, 0);
INTERPOSE(malloc, void *, (size_t n), (n), 0, 0);
INTERPOSE(calloc, void *, (size_t n, size_t k), (n, k), 0, 0);
INTERPOSE(realloc, void *, (void *p, size_t n), (p, n), 0, 0);
INTERPOSE(posix_memalign, int, (void **p, size_t a, size_t n), (p, a, n), 0, 0);
INTERPOSE(read, ssize_t, (int fd, void *p, size_t n), (fd, p, n), 1, 0);
INTERPOSE(readv, ssize_t, (int fd, const struct iovec *v, int n), (fd, v, n), 1, 1);
INTERPOSE(recv, ssize_t, (int fd, void *p, size_t n, int f), (fd, p, n, f), 1, 0);
INTERPOSE(recvfrom, ssize_t, (int fd, void *p, size_t n, int f, struct sockaddr *a, socklen_t *l),
          (fd, p, n, f, a, l), 1, 0);
INTERPOSE(recvmsg, ssize_t, (int fd, struct msghdr *m, int f), (fd, m, f), 1, 0);
INTERPOSE(write, ssize_t, (int fd, const void *p, size_t n), (fd, p, n), 2, 0);
INTERPOSE(writev, ssize_t, (int fd, const struct iovec *v, int n), (fd, v, n), 2, 1);
INTERPOSE(send, ssize_t, (int fd, const void *p, size_t n, int f), (fd, p, n, f), 2, 0);
INTERPOSE(sendto, ssize_t, (int fd, const void *p, size_t n, int f, const struct sockaddr *a, socklen_t l),
          (fd, p, n, f, a, l), 2, 0);
INTERPOSE(sendmsg, ssize_t, (int fd, const struct msghdr *m, int f), (fd, m, f), 2, 0);
