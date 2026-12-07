#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <unistd.h>

static _Atomic unsigned long long allocation_calls, requested_bytes, read_calls, write_calls, stdout_writes;

static void record_allocation(size_t size) {
    atomic_fetch_add_explicit(&allocation_calls, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&requested_bytes, size, memory_order_relaxed);
}

static void *count_malloc(size_t size) {
    record_allocation(size);
    return malloc(size);
}

static void *count_calloc(size_t count, size_t size) {
    record_allocation(count * size);
    return calloc(count, size);
}

static void *count_realloc(void *ptr, size_t size) {
    record_allocation(size);
    return realloc(ptr, size);
}

static int count_posix_memalign(void **ptr, size_t align, size_t size) {
    record_allocation(size);
    return posix_memalign(ptr, align, size);
}

static ssize_t count_read(int fd, void *buffer, size_t count) {
    atomic_fetch_add_explicit(&read_calls, 1, memory_order_relaxed);
    return read(fd, buffer, count);
}

static void record_write(int fd) {
    atomic_fetch_add_explicit(&write_calls, 1, memory_order_relaxed);
    if (fd == STDOUT_FILENO)
        atomic_fetch_add_explicit(&stdout_writes, 1, memory_order_relaxed);
}

static ssize_t count_write(int fd, const void *buffer, size_t count) {
    record_write(fd);
    return write(fd, buffer, count);
}

static ssize_t count_writev(int fd, const struct iovec *iov, int count) {
    record_write(fd);
    return writev(fd, iov, count);
}

#define HOOK(new, old) \
    __attribute__((used, section("__DATA,__interpose"))) \
    static const void *hook_##old[] = {(const void *)&new, (const void *)&old}

HOOK(count_malloc, malloc);
HOOK(count_calloc, calloc);
HOOK(count_realloc, realloc);
HOOK(count_posix_memalign, posix_memalign);
HOOK(count_read, read);
HOOK(count_write, write);
HOOK(count_writev, writev);

__attribute__((destructor))
static void report(void) {
    fprintf(stderr, "PORT_COUNTERS {\"allocation_calls\":%llu,\"requested_bytes\":%llu,"
            "\"read_calls\":%llu,\"write_calls\":%llu,\"stdout_writes\":%llu}\n",
            atomic_load(&allocation_calls), atomic_load(&requested_bytes),
            atomic_load(&read_calls), atomic_load(&write_calls), atomic_load(&stdout_writes));
}
