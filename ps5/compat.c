/* PS5-only adapters outside shim/: statfs symvers and the
 * cpuset query below. libc's FreeBSD 11 ABI (--cfg libc_unstable_freebsd_version="11") asks for
 * statfs@FBSD_1.0 and fstatfs@FBSD_1.0; the SDK exports them unversioned, with the same FreeBSD 11
 * struct statfs (MNAMELEN 88), so forwarding is enough, as shim/freebsd11.c does for stat. Plain
 * fstatfs is the shim's --wrap=fstatfs (raw syscall 397, the FreeBSD 11 layout).
 */
#include <sys/param.h>
#include <sys/mount.h>

int ps5_statfs(const char *path, struct statfs *buffer) {
    return statfs(path, buffer);
}
int ps5_fstatfs(int fd, struct statfs *buffer) {
    return fstatfs(fd, buffer);
}
__asm__(".symver ps5_statfs,statfs@FBSD_1.0");
__asm__(".symver ps5_fstatfs,fstatfs@FBSD_1.0");

/* std's available_parallelism asks cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1) with
 * libc's 256-bit cpuset_t; the PS5 refuses that (ERANGE) and std fell back to sysconf's 16 CPUs,
 * while a payload may run on 5 (mask 0xea00: CPUs 9, 11, 13-15), so every pool ran 3x
 * oversubscribed (a .pkg's Kraken at 9 MB/s with 15 threads, 43 with 4). The thread query with the
 * kernel's 128-bit set works, and a thread starts with its process's mask, so the process query is
 * answered from the calling thread's. */
#include <string.h>
#include <sys/types.h>
int __real_cpuset_getaffinity(int level, int which, id_t id, size_t size, void *mask);
int __wrap_cpuset_getaffinity(int level, int which, id_t id, size_t size, void *mask) {
    enum { WHICH_TID = 1, WHICH_PID = 2, KERNEL_SET = 16 };
    if (which == WHICH_PID && id == (id_t)-1 && size >= KERNEL_SET) {
        memset(mask, 0, size);
        return __real_cpuset_getaffinity(level, WHICH_TID, -1, KERNEL_SET, mask);
    }
    return __real_cpuset_getaffinity(level, which, id, size, mask);
}

/* Serialize ps5-payload-sdk's unlocked kernel R/W and proc_cache primitives.
 * crt1.o's kernel_copyin/kernel_copyout share global rw_pair/rw_pipe/pipe_addr without a lock,
 * and kernel_get_proc shares proc_cache/proc_cache_counter without a lock. Because crt1.o runs
 * kernel_copyout inside _start/__kernel_init/__rtld_sprx_init before PLT imports (such as
 * pthread_mutex_lock) are bound, these locks are strictly PLT-free atomic spin-sleep locks
 * (matching ps5upload's sdk-crt krw_take/krw_give). Lock order: kproc_lock -> krw_lock (strict
 * DAG; kernel_copyin/out are leaf syscalls and never call kernel_get_proc). */
#include <stdint.h>
#include <stddef.h>
#if !defined(__FreeBSD__)
#include <sched.h>
#endif

static void km_spin_sleep_1ms(void) {
#if defined(__FreeBSD__) && defined(__x86_64__)
    struct { long sec; long nsec; } ts = { 0, 1000000L };
    register long rax __asm__("rax") = 240; /* SYS_nanosleep */
    register const void *rdi __asm__("rdi") = &ts;
    register void *rsi __asm__("rsi") = 0;
    /* FreeBSD amd64 returns td_retval[1] in rdx and does not keep r8-r10: all clobbered. */
    __asm__ __volatile__("syscall"
        : "+a"(rax)
        : "D"(rdi), "S"(rsi)
        : "rcx", "rdx", "r8", "r9", "r10", "r11", "cc", "memory");
#else
    sched_yield();
#endif
}

/* Separate 64-byte cache lines eliminate false sharing between km_kproc_lock and km_krw_lock.
 * TTAS with truncated exponential PAUSE backoff keeps contended waiters on shared reads
 * instead of hammering the cache line with failing CAS invalidations. */
struct km_cacheline_lock {
    _Alignas(64) unsigned int state;
};

static void km_cpu_relax(void) {
#if defined(__x86_64__)
    __asm__ __volatile__("pause");
#elif defined(__aarch64__)
    __asm__ __volatile__("yield");
#endif
}

static void km_atomic_backoff(unsigned int *spins, unsigned int *backoff) {
    if (*spins < 2000u) {
        (*spins)++;
        for (unsigned int i = 0; i < *backoff; i++) {
            km_cpu_relax();
        }
        if (*backoff < 64u) {
            *backoff <<= 1;
        }
    } else {
        km_spin_sleep_1ms();
    }
}

static void km_atomic_lock(unsigned int *slot) {
    unsigned int expected = 0;
    if (__atomic_compare_exchange_n(slot, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        return;
    }
    unsigned int spins = 0;
    unsigned int backoff = 1u;
    for (;;) {
        while (__atomic_load_n(slot, __ATOMIC_RELAXED) != 0u) {
            km_atomic_backoff(&spins, &backoff);
        }
        expected = 0;
        if (__atomic_compare_exchange_n(slot, &expected, 1u, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
            return;
        }
        km_atomic_backoff(&spins, &backoff);
    }
}

static void km_atomic_unlock(unsigned int *slot) {
    __atomic_store_n(slot, 0u, __ATOMIC_RELEASE);
}

static struct km_cacheline_lock km_krw_lock = { 0 };
static struct km_cacheline_lock km_kproc_lock = { 0 };

int32_t __real_kernel_copyin(const void *udaddr, intptr_t kaddr, size_t len);
int32_t __real_kernel_copyout(intptr_t kaddr, void *udaddr, size_t len);
intptr_t __real_kernel_get_proc(pid_t pid);

int32_t __wrap_kernel_copyin(const void *udaddr, intptr_t kaddr, size_t len) {
    km_atomic_lock(&km_krw_lock.state);
    int32_t rc = __real_kernel_copyin(udaddr, kaddr, len);
    km_atomic_unlock(&km_krw_lock.state);
    return rc;
}

int32_t __wrap_kernel_copyout(intptr_t kaddr, void *udaddr, size_t len) {
    km_atomic_lock(&km_krw_lock.state);
    int32_t rc = __real_kernel_copyout(kaddr, udaddr, len);
    km_atomic_unlock(&km_krw_lock.state);
    return rc;
}

intptr_t __wrap_kernel_get_proc(pid_t pid) {
    km_atomic_lock(&km_kproc_lock.state);
    intptr_t proc = __real_kernel_get_proc(pid);
    km_atomic_unlock(&km_kproc_lock.state);
    return proc;
}
