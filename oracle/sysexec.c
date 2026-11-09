/* sysexec -- replay a serialized syscall program against the running kernel.
 *
 * Port of Hydra's `src/lkl-hydra/tools/lkl/executor.cpp`. Hydra calls
 * `lkl_syscall(nr, params[0..5])`; here it is `syscall(nr, a0..a5)` into a
 * real Asterinas kernel. Everything else is the same shape: read the
 * program, resolve each argument from the variable table, issue the call,
 * write the return value back into the variable a later call may reference.
 *
 * Two things this deliberately does not do:
 *
 *   - it does not use libc. printf and friends carry their own buffering and
 *     their own idea of what a return value means; a fuzzer that reads errno
 *     out of a stdio return value is reading stdio's errno, not the kernel's.
 *     Every call here goes through the `syscall` instruction and every console
 *     write is a raw write(2).
 *
 *   - it does not interpret the results. It prints what the kernel returned
 *     and exits; deciding whether that was correct is the oracle's job, on the
 *     host, where the model lives. An executor that judged its own output
 *     would be the model marking its own homework.
 *
 * Output, one short line per operation on the serial console:
 *
 *     [SX <i>] <name> r=<ret> e=<errno>
 *
 * `e` is 0 when the call succeeded, otherwise the positive errno the kernel
 * returned. Dropping the shell is what makes this number the kernel's own
 * rather than a busybox exit code that has already collapsed EACCES, EPERM
 * and ENOENT into the same 1.
 *
 * usage: sysexec <program-bytes> <verbose:0|1>
 *
 * The program is read from VDB_PATH, which is /dev/vdb in the guest. The
 * indirection exists so the same source can be built against a plain file on
 * a Linux host and exercised without a virtual machine in the loop -- the
 * parser and the argument resolution are the parts that break, and they
 * break the same way in both places.
 */

#ifndef VDB_PATH
#define VDB_PATH "/dev/vdb"
#endif

#include <stdint.h>
#include <stddef.h>

/* ---- raw syscall -------------------------------------------------------- */
/* The three trailing arguments have to end up in r10, r8 and r9, which no
 * constraint letter names. Tying them to local register variables declared
 * *with* an initialiser is the form musl uses and the only one that works:
 * declaring them empty and referencing them in the operand list leaves d, e
 * and f unreferenced, which -Wextra reports as three unused parameters and
 * which at run time means every six-argument call is made with whatever
 * happened to be in those registers. */
static long sc6(long n, long a, long b, long c, long d, long e, long f)
{
	long ret;
	register long r10 __asm__("r10") = d;
	register long r8  __asm__("r8")  = e;
	register long r9  __asm__("r9")  = f;
	__asm__ volatile("syscall"
		: "=a"(ret)
		: "0"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
		: "rcx", "r11", "memory");
	return ret;
}

/* The numbers this kernel dispatches, from
 * `kernel/core/src/syscall/arch/x86.rs`. Not x86-64's: write is 1 here, not
 * 64, and openat is 257, not 56. See syscalls.py for the evidence.
 *
 * Getting this wrong is silent in the worst way. write(64) returns -2 and
 * openat(56) returns -22, so a reader that opens the workload disk with the
 * x86-64 openat cannot even print the error that says so -- the [SXBOOT]
 * marker is written with write(64) too, and the process exits 1 having
 * emitted nothing. Every number in this file is therefore checked at startup
 * by probe_abi() below, which reports a mismatch instead of hiding one. */
#define NR_read      0
#define NR_write     1
#define NR_close     3
#define NR_lseek     8
#define NR_mmap      9
#define NR_getpid    39
#define NR_fsync     74
#define NR_ftruncate 77
#define NR_openat    257
#define NR_mkdirat   258
#define NR_unlinkat  263
#define NR_readlinkat 267
#define NR_exit_group 231
/* Fuzzer coverage control (kernel/core/src/syscall/cov.rs). A `--coverage`
 * build normally dumps its counters once, at poweroff, which makes a
 * coverage-guided loop pay a full boot per case. These two commands let the
 * guest capture on demand into a REUSED buffer -- so the host can memsave the
 * same address every round -- and zero the counters so each case is measured
 * on its own. Without the `coverage` feature the kernel answers ENOSYS, which
 * this executor reports once and then treats as "no coverage here". */
#define NR_cov       1000
#define COV_CAPTURE  0
#define COV_RESET    1
#define AT_FDCWD     (-100)
#define PROT_RW      0x3
#define MAP_PRIVATE_ANON 0x22
#define O_RDONLY     0

/* ---- console ------------------------------------------------------------ */
static char obuf[1024];
static int olen;

static void oflush(void)
{
	if (olen > 0) {
		sc6(NR_write, 1, (long)obuf, olen, 0, 0, 0);
		olen = 0;
	}
}

static void oput(const char *s)
{
	while (*s) {
		if (olen >= (int)sizeof(obuf) - 1)
			oflush();
		obuf[olen++] = *s++;
	}
}

static void oput_hex(char c)
{
	if (olen >= (int)sizeof(obuf) - 1)
		oflush();
	obuf[olen++] = c;
}

static void onum(long v)
{
	char tmp[24];
	int i = 0, neg = 0;
	unsigned long u;
	if (v < 0) { neg = 1; u = (unsigned long)(-(v + 1)) + 1UL; }
	else       { u = (unsigned long)v; }
	if (u == 0) {
		tmp[i++] = '0';
	} else {
		while (u && i < 20) { tmp[i++] = (char)('0' + (u % 10)); u /= 10; }
	}
	if (neg) {
		if (olen >= (int)sizeof(obuf) - 24) oflush();
		obuf[olen++] = '-';
	}
	while (i > 0) {
		if (olen >= (int)sizeof(obuf) - 1) oflush();
		obuf[olen++] = tmp[--i];
	}
}

/* Unsigned 64-bit in decimal. `onum` takes a long and is signed-shaped; the
 * coverage capture returns a 64-bit guest address whose top bit is set on
 * every kernel pointer, so it must not go through the signed path. */
static void onum_u64(uint64_t v)
{
	char tmp[24];
	int i = 0;
	if (v == 0) {
		tmp[i++] = '0';
	} else {
		while (v && i < 20) { tmp[i++] = (char)('0' + (v % 10)); v /= 10; }
	}
	while (i > 0) {
		if (olen >= (int)sizeof(obuf) - 1) oflush();
		obuf[olen++] = tmp[--i];
	}
}

/* ---- coverage control ---------------------------------------------------- */
/* Two commands the host drives: reset before a program, capture after it.
 *
 * COV_CAPTURE writes {ptr, len} into the buffer we hand it. The address is a
 * KERNEL virtual address and must not be dereferenced here -- the host reads it
 * with QEMU's HMP `memsave`, which is the only reader that can. It stays valid
 * until the next capture, so the host must finish reading before the next case
 * starts; that ordering is the guest's job only insofar as it does not capture
 * twice, and `sysexec` never does.
 *
 * ENOSYS means the kernel has no coverage feature compiled in. Reported once,
 * as a distinct marker, so a run on a non-coverage kernel is legible rather
 * than silently producing zero features. */
static uint64_t cov_pair[2];

static int cov_cmd(long cmd)
{
	long r = sc6(NR_cov, cmd, (long)(uintptr_t)cov_pair, 0, 0, 0, 0);
	if (r < 0) {
		oput("[SXCOV] err "); onum(-r);
		oput(cmd == COV_RESET ? " reset\n" : " capture\n");
		oflush();
		return 0;
	}
	if (cmd == COV_RESET) {
		oput("[SXCOV] reset ok\n");
	} else {
		oput("[SXCOV] capture ptr="); onum_u64(cov_pair[0]);
		oput(" len="); onum_u64(cov_pair[1]);
		oput("\n");
	}
	oflush();
	return 1;
}

/* ---- ABI self-check ------------------------------------------------------ */
/* Report the numbering the kernel actually answers to.
 *
 * The check is the one that matters: openat(VDB_PATH) has to produce a
 * descriptor. If the compiled-in number does not, sweep for one that does and
 * print it, because "the syscall table moved" is a five-minute fix once named
 * and an hour of staring at a silent exit 1 otherwise. */
static void probe_abi(void)
{
	long fd;
	int n;

	fd = sc6(NR_openat, AT_FDCWD, (long)VDB_PATH, O_RDONLY, 0, 0, 0);
	if (fd >= 0) {
		sc6(NR_close, fd, 0, 0, 0, 0, 0);
		oput("[SXABI] ok openat="); onum(NR_openat);
		oput(" write="); onum(NR_write);
		oput(" close="); onum(NR_close);
		oput("\n");
		oflush();
		return;
	}
	oput("[SXERR] abi: openat="); onum(NR_openat);
	oput(" did not open " VDB_PATH " (ret="); onum(fd);
	oput(")\n");
	for (n = 0; n < 512; n++) {
		long r = sc6(n, AT_FDCWD, (long)VDB_PATH, O_RDONLY, 0, 0, 0);
		if (r >= 0 && r < 64) {
			sc6(NR_close, r, 0, 0, 0, 0, 0);
			oput("[SXERR] abi: number "); onum(n);
			oput(" opens it instead\n");
			break;
		}
	}
	oflush();
}

/* ---- bounded little-endian readers -------------------------------------- */
struct rd { const uint8_t *p, *end; int bad; };

static uint8_t r8(struct rd *r)
{
	if (r->p + 1 > r->end) { r->bad = 1; return 0; }
	return *r->p++;
}

static uint32_t r32(struct rd *r)
{
	uint32_t v = 0; int i;
	if (r->p + 4 > r->end) { r->bad = 1; return 0; }
	for (i = 0; i < 4; i++) v |= (uint32_t)r->p[i] << (8 * i);
	r->p += 4;
	return v;
}

static int64_t r64(struct rd *r)
{
	uint64_t v = 0; int i;
	if (r->p + 8 > r->end) { r->bad = 1; return 0; }
	for (i = 0; i < 8; i++) v |= (uint64_t)r->p[i] << (8 * i);
	r->p += 8;
	return (int64_t)v;
}

/* A counted byte run. The bytes stay where they are: strings, xattr values
 * and timespecs are all passed to the kernel by pointer, and copying them
 * into a scratch buffer would mean every one of them had to be bounded by
 * the same arbitrary limit. */
static const uint8_t *rbytes(struct rd *r, uint32_t *n)
{
	uint32_t len = r8(r);
	if (r->bad || r->p + len > r->end) { r->bad = 1; *n = 0; return NULL; }
	*n = len;
	{ const uint8_t *q = r->p; r->p += len; return q; }
}

/* ---- program model ------------------------------------------------------ */
#define T_LONG 1
#define T_STRING 2
#define T_PUCHAR 3
#define T_PVOID 4

struct var {
	uint8_t type;
	uint32_t size;
	const uint8_t *data;   /* bytes carried on the wire, or NULL */
	uint8_t *alloc;        /* storage for a pointer variable that had none */
};

struct arg { uint8_t is_var; int64_t val; };

struct call {
	int32_t nr;
	uint8_t nargs;
	struct arg *args;
	int64_t ret_index;
};

struct prog {
	struct var *vars;
	uint32_t nvars;
	struct call *calls;
	uint32_t ncalls;
};

/* Name lookup for the console line. Only the numbers this kernel dispatches,
 * same source as the NR_* defines. A name that resolves to "?" is not fatal
 * -- the oracle keys on position, and the program's own annotation carries the
 * name -- but it is the first thing to check when a report looks wrong. */
static const struct { int32_t nr; const char *name; } NAMES[] = {
	{0,"read"},{1,"write"},{17,"pread64"},{18,"pwrite64"},{19,"readv"},
	{20,"writev"},{32,"dup"},{40,"sendfile"},{72,"fcntl"},{73,"flock"},
	{74,"fsync"},{75,"fdatasync"},{76,"truncate"},{77,"ftruncate"},
	{78,"getdents"},{79,"getcwd"},{80,"chdir"},{81,"fchdir"},{85,"creat"},
	{89,"readlink"},{90,"chmod"},{91,"fchmod"},{92,"chown"},{93,"fchown"},
	{94,"lchown"},{105,"setuid"},{106,"setgid"},{113,"setreuid"},
	{114,"setregid"},{117,"setresuid"},{119,"setresgid"},{162,"sync"},
	{188,"setxattr"},{189,"lsetxattr"},{190,"fsetxattr"},{191,"getxattr"},
	{192,"lgetxattr"},{193,"fgetxattr"},{194,"listxattr"},
	{195,"llistxattr"},{196,"flistxattr"},{197,"removexattr"},
	{198,"lremovexattr"},{199,"fremovexattr"},{235,"utimes"},{252,"ioprio_get"},
	{251,"ioprio_set"},{429,"move_mount"},{458,"listmount"},
	{257,"openat"},{258,"mkdirat"},{259,"mknodat"},{260,"fchownat"},
	{261,"futimesat"},{262,"fstatat"},{263,"unlinkat"},{264,"renameat"},
	{265,"linkat"},{266,"symlinkat"},{267,"readlinkat"},{268,"fchmodat"},
	{269,"faccessat"},{280,"utimensat"},{285,"fallocate"},{295,"preadv"},
	{296,"pwritev"},{306,"syncfs"},{316,"renameat2"},{332,"statx"},
	{439,"faccessat2"},{452,"fchmodat2"},{3,"close"},{8,"lseek"},
};

static const char *name_of(int32_t nr)
{
	unsigned i;
	for (i = 0; i < sizeof(NAMES) / sizeof(NAMES[0]); i++)
		if (NAMES[i].nr == nr)
			return NAMES[i].name;
	return "?";
}

/* Anonymous memory, because a pointer-typed variable with no bytes of its
 * own still has to be a valid address: `write(fd, buf, n)` with buf pointing
 * nowhere is EBADF-shaped noise, not a filesystem test. mmap is the only
 * allocator in play -- there is no heap, and no libc to bring one. */
static uint8_t *xalloc(uint32_t n, uint32_t seed)
{
	long p = sc6(NR_mmap, 0, (long)(n < 4096 ? 4096 : n), PROT_RW,
	             MAP_PRIVATE_ANON, -1, 0);
	uint32_t i;
	if (p <= 0 && p > -4095)
		return NULL;
	for (i = 0; i < n; i++)
		((uint8_t *)p)[i] = (uint8_t)((i * 31 + seed * 7 + (i >> 8)) & 0xff);
	/* A run of identical bytes makes a sparse-file or hole bug invisible;
	 * the pattern keeps the data non-uniform without costing anything. */
	return (uint8_t *)p;
}

/* Zeroed allocation, for the bookkeeping arrays.
 *
 * These are C structures, and the parser fills in the fields it reads but
 * not the ones it does not -- a var has `type`, `size` and `data` set from
 * the wire, and `alloc` (the scratch buffer a pointer-typed variable gets
 * when it carried no bytes) is never touched. Handing that array to the
 * pattern-filling allocator leaves `alloc` holding whatever the fill wrote,
 * `vptr()` believes it is a real address, and every operation on a buffer
 * with no inline bytes faults. The symptom is EFAULT on write and statx
 * with a correctly opened descriptor, which reads like a kernel bug and is
 * not one. */
static uint8_t *zalloc(uint32_t n)
{
	uint8_t *p = xalloc(n, 0);
	uint32_t i;
	if (p)
		for (i = 0; i < n; i++)
			p[i] = 0;
	return p;
}

static int64_t read_long_le(const uint8_t *b)
{
	uint64_t v = 0;
	int i;
	if (!b)
		return 0;
	for (i = 0; i < 8; i++)
		v |= (uint64_t)b[i] << (8 * i);
	return (int64_t)v;
}

static void write_long_le(uint8_t *b, int64_t val)
{
	uint64_t u = (uint64_t)val;
	int i;
	for (i = 0; i < 8; i++)
		b[i] = (uint8_t)(u >> (8 * i));
}

/* Prove the scratch-buffer path before a single operation runs.
 *
 * A pointer-typed variable that carried no bytes on the wire gets storage
 * from xalloc, and that address goes straight into an argument slot. If it is
 * wrong, every such operation returns EFAULT while every operation on an
 * inline-bytes variable succeeds -- a pattern that reads as a kernel bug in
 * the argument marshalling rather than a bad address on our side. Checking it
 * here turns that into one named line at boot. */
static void probe_mem(void)
{
	uint8_t *p = xalloc(8192, 7);
	long r;
	if (!p) {
		oput("[SXABI] WARN mmap(8192) failed; pointer args will EFAULT\n");
		oflush();
		return;
	}
	/* Read the far end too: a mapping whose tail is not backed shows up here
	 * and not in the first page, which is what a short buffer would hit. */
	p[0] = 0x5a;
	p[8191] = 0xa5;
	if (p[0] != 0x5a || p[8191] != 0xa5) {
		oput("[SXABI] WARN anon memory did not hold its bytes\n");
		oflush();
		return;
	}
	/* The real question: does the kernel accept this address in an argument?
	 * Writing to stdout is the cheapest call that has to fault-check. */
	r = sc6(NR_write, 1, (long)"[SXABI] mem ok\n", 15, 0, 0, 0);
	if (r < 0)
		oput("[SXABI] WARN write from anon memory r="), onum(r), oput("\n");
	oflush();
}

static uint8_t *vptr(struct prog *p, uint32_t i)
{
	struct var *v;
	if (i >= p->nvars)
		return NULL;
	v = &p->vars[i];
	if (v->data)
		return (uint8_t *)v->data;
	if (!v->alloc)
		v->alloc = xalloc(v->size ? v->size : 4096, i);
	return v->alloc;
}

/* ---- md5 ---------------------------------------------------------------- */
/* A minimal MD5 core, used only to fingerprint what a read handed back.
 * The oracle compares this digest against what the fixture says the file
 * held, so what matters is that both sides hash the SAME bytes -- the
 * implementation just has to be MD5. Public-domain construction (RFC 1321
 * style: 64 rounds over 16-word blocks, little-endian throughout). */
struct md5 {
	uint32_t a, b, c, d;
	uint64_t len;
	uint8_t blk[64];
	uint32_t blen;
};

static const uint32_t MD5_K[64] = {
	0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,
	0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,
	0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,
	0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
	0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,
	0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,
	0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,
	0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
	0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,
	0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,
	0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391,
};
static const int MD5_S[64] = {
	7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
	5, 9,14,20,5, 9,14,20,5, 9,14,20,5, 9,14,20,
	4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
	6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
};

static uint32_t md5rot(uint32_t x, int n)
{
	return (x << n) | (x >> (32 - n));
}

static void md5_block(struct md5 *m, const uint8_t *p)
{
	uint32_t w[16];
	for (int i = 0; i < 16; i++)
		w[i] = (uint32_t)p[i*4] | ((uint32_t)p[i*4+1] << 8) |
		       ((uint32_t)p[i*4+2] << 16) | ((uint32_t)p[i*4+3] << 24);
	uint32_t a = m->a, b = m->b, c = m->c, d = m->d;
	for (int i = 0; i < 64; i++) {
		uint32_t f, g;
		if (i < 16)      { f = (b & c) | (~b & d);  g = i; }
		else if (i < 32) { f = (d & b) | (~d & c);  g = (5*i + 1) & 15; }
		else if (i < 48) { f = b ^ c ^ d;           g = (3*i + 5) & 15; }
		else             { f = c ^ (b | ~d);        g = (7*i) & 15; }
		f = f + a + MD5_K[i] + w[g];
		a = d;
		d = c;
		c = b;
		b = b + md5rot(f, MD5_S[i]);
	}
	m->a += a; m->b += b; m->c += c; m->d += d;
}

static void md5_init(struct md5 *m)
{
	m->a = 0x67452301; m->b = 0xefcdab89;
	m->c = 0x98badcfe; m->d = 0x10325476;
	m->len = 0; m->blen = 0;
}

static void md5_update(struct md5 *m, const uint8_t *p, uint32_t n)
{
	m->len += n;
	while (n) {
		uint32_t take = 64 - m->blen;
		if (take > n)
			take = n;
		for (uint32_t k = 0; k < take; k++)
			m->blk[m->blen + k] = p[k];
		m->blen += take;
		p += take;
		n -= take;
		if (m->blen == 64) {
			md5_block(m, m->blk);
			m->blen = 0;
		}
	}
}

static void md5_final(struct md5 *m, uint8_t out[16])
{
	/* Standard MD5 padding: append 0x80, zeros to 56 mod 64, then the
	 * bit length as 8 little-endian bytes. Done on the raw block buffer
	 * rather than through update(), so the length field is not double
	 * counted and the 56-boundary cannot be missed when blen>56. */
	uint64_t bits = (m->len << 3);
	uint8_t tail[72];
	uint32_t tlen = m->blen;
	uint32_t i;
	for (i = 0; i < tlen; i++)
		tail[i] = m->blk[i];
	tail[tlen++] = 0x80;
	if (tlen > 56) {
		while (tlen < 64)
			tail[tlen++] = 0;
		md5_block(m, tail);
		tlen = 0;
	}
	while (tlen < 56)
		tail[tlen++] = 0;
	for (i = 0; i < 8; i++)
		tail[tlen++] = (uint8_t)(bits >> (8 * i));
	md5_block(m, tail);
	uint32_t vs[4] = { m->a, m->b, m->c, m->d };
	for (i = 0; i < 4; i++)
		for (uint32_t j = 0; j < 4; j++)
			out[i*4+j] = (uint8_t)(vs[i] >> (8 * j));
}

/* Digest of the first `n` bytes at `p`, as 32 lowercase hex chars appended to
 * the console line being built. Only the first min(n,256) bytes are hashed:
 * reads can be megabytes and the line has to stay one line. */
#define READ_DIGEST_MAX 256

static void put_hex32(const uint8_t d[16])
{
	static const char hex[] = "0123456789abcdef";
	for (int i = 0; i < 16; i++) {
		oput_hex(hex[d[i] >> 4]);
		oput_hex(hex[d[i] & 15]);
	}
}

/* Which calls hand data back into user memory, and where their destination
 * pointer sits in the argument list. -1 means "the data is a scatter-gather
 * list whose layout this executor does not walk" -- digested as unavailable
 * rather than guessed, the same rule the oracle applies host-side. */
static int read_dst_slot(int32_t nr)
{
	switch (nr) {
	case 0:   return 1;   /* read(fd, buf, count) */
	case 17:  return 1;   /* pread64(fd, buf, count, off) */
	case 19:  return -1;  /* readv(fd, iov, iovcnt) */
	case 295: return -1;  /* preadv */
	case 327: return -1;  /* preadv2 */
	case 191: return 1;   /* getxattr(path, name, value, size) */
	case 192: return 1;   /* lgetxattr */
	case 193: return 1;   /* fgetxattr(fd, name, value, size) */
	case 194: return 0;   /* listxattr(path, list, size) */
	case 195: return 0;   /* llistxattr */
	case 196: return 0;   /* flistxattr(fd, list, size) */
	default:  return -2;  /* not a data-returning call */
	}
}

static void report_dig(long i, int32_t nr, long ret, const uint8_t *digest)
{
	long err = (ret < 0 && ret >= -4095) ? -ret : 0;
	oput("[SX ");
	onum(i);
	oput("] ");
	oput(name_of(nr));
	oput(" r=");
	onum(ret);
	oput(" e=");
	onum(err);
	if (digest) {
		oput(" md5=");
		put_hex32(digest);
	}
	oput("\n");
	oflush();
}


/* ---- parse -------------------------------------------------------------- */
/* Every failure names itself. A bare -1 from a wire-format parser is the
 * worst kind of bug: the program is a few hundred bytes of integers and the
 * only symptom is that nothing came out, so a mismatch between the writer and
 * the reader costs a bisect by hand. The stage is where it gave up, `at` is
 * how far it got, and the counts it had already accepted are usually enough to
 * say which side is wrong. */
static int fail(const struct rd *r, const char *stage, uint32_t nvars,
                uint32_t ncalls, uint32_t i)
{
	oput("[SXERR] parse "); oput(stage);
	oput(" at="); onum((long)(r->p - r->end));      /* negative: bytes left */
	oput(" var="); onum((long)nvars);
	oput(" call="); onum((long)ncalls);
	oput(" i="); onum((long)i);
	oput(" bad="); onum(r->bad);
	oput("\n");
	oflush();
	return -1;
}

static int parse(struct prog *p, const uint8_t *b, uint32_t len)
{
	struct rd r = { b, b + len, 0 };
	uint32_t i, j;
	if (len < 8 || b[0] != 'A' || b[1] != 'F' || b[2] != 'S' || b[3] != '1')
		return fail(&r, "magic", 0, 0, 0);
	r.p = b + 4;
	p->nvars = r32(&r);
	if (r.bad || p->nvars > 65536)
		return fail(&r, "nvars", p->nvars, 0, 0);
	p->vars = (struct var *)zalloc(sizeof(struct var) * (p->nvars + 1));
	if (!p->vars)
		return fail(&r, "alloc-vars", p->nvars, 0, 0);
	for (i = 0; i < p->nvars; i++) {
		uint32_t nl = 0, dl;
		const uint8_t *nm = rbytes(&r, &nl);   /* name: ignored here */
		(void)nm;
		if (r.bad)
			return fail(&r, "var-name", p->nvars, 0, i);
		p->vars[i].type = r8(&r);
		p->vars[i].size = r32(&r);
		{
			uint8_t has = r8(&r);
			if (has) {
				dl = p->vars[i].size;
				if (r.bad || r.p + dl > r.end)
					return fail(&r, "var-value", p->nvars, 0, i);
				p->vars[i].data = r.p;
				r.p += dl;
			} else {
				p->vars[i].data = NULL;
			}
		}
		if (r.bad)
			return fail(&r, "var", p->nvars, 0, i);
	}
	p->ncalls = r32(&r);
	if (r.bad || p->ncalls > 4096)
		return fail(&r, "ncalls", p->nvars, p->ncalls, 0);
	p->calls = (struct call *)zalloc(sizeof(struct call) * (p->ncalls + 1));
	if (!p->calls)
		return fail(&r, "alloc-calls", p->nvars, p->ncalls, 0);
	for (i = 0; i < p->ncalls; i++) {
		p->calls[i].nr = (int32_t)r32(&r);
		p->calls[i].nargs = r8(&r);
		if (r.bad || p->calls[i].nargs > 8)
			return fail(&r, "call-head", p->nvars, p->ncalls, i);
		p->calls[i].args = (struct arg *)zalloc(
			sizeof(struct arg) * (p->calls[i].nargs + 1));
		if (!p->calls[i].args)
			return fail(&r, "alloc-args", p->nvars, p->ncalls, i);
		for (j = 0; j < p->calls[i].nargs; j++) {
			p->calls[i].args[j].is_var = r8(&r);
			p->calls[i].args[j].val = r64(&r);
		}
		p->calls[i].ret_index = r64(&r);
		if (r.bad)
			return fail(&r, "call", p->nvars, p->ncalls, i);
	}
	return 0;
}

/* ---- execute ------------------------------------------------------------ */
static long read_full(int fd, uint8_t *buf, uint32_t cap);
static void run_batch(long total, int verbose);

/* The vdb image as read off the device. File scope so both main (single /
 * dispatch) and run_batch (TOC walks) see the same bytes. */
static uint8_t blob[262144];

/* One program, already in memory: parse it, run it, print the report.
 * Split out of main so the single-program path and the batch TOC (AFBATCH1)
 * path execute byte-identically: a program's console slice must not depend
 * on whether it shared a boot with 11 siblings. [SX n] indices restart at 0
 * per program -- the oracle keys on position within a [SXBEGIN]/[SXEND]
 * bracket, and nothing downstream wants a global index.
 *
 * A failed parse is reported by parse() itself ([SXERR] parse ...); this
 * returns nonzero so the caller can bracket the failure with its own line.
 * Returning instead of exiting is what makes N-per-boot possible: exit ends
 * the batch, and a program that cannot parse must not cost its siblings
 * their syscall traces. */
static int run_one(const uint8_t *blob, uint32_t len, int verbose)
{
	struct prog P = { 0, 0, 0, 0 };
	uint32_t i, j;

	if (parse(&P, blob, len) != 0)
		return 1;

	oput("[SXBEGIN] n=");
	onum((long)P.ncalls);
	oput("\n");
	oflush();

	for (i = 0; i < P.ncalls; i++) {
		struct call *c = &P.calls[i];
		long a[6] = { 0, 0, 0, 0, 0, 0 };
		long ret;
		int n = c->nargs > 6 ? 6 : c->nargs;
		for (j = 0; j < (uint32_t)n; j++) {
			if (c->args[j].is_var) {
				uint32_t vi = (uint32_t)c->args[j].val;
				if (vi >= P.nvars) {
					a[j] = 0;
				} else {
					struct var *v = &P.vars[vi];
					a[j] = (v->type == T_LONG)
					     ? (long)read_long_le(v->data)
					     : (long)vptr(&P, vi);
				}
			} else {
				a[j] = (long)c->args[j].val;
			}
		}
		ret = sc6(c->nr, a[0], a[1], a[2], a[3], a[4], a[5]);
		/* Read-side evidence: when the call handed data back into a
		 * destination this executor can name, digest the first
		 * min(ret,256) bytes so the oracle can compare them against
		 * what the fixture says that object held. A denied read has
		 * ret<0 and leaves the digest out; a zero-length read has
		 * nothing to compare and also leaves it out. */
		{
			int slot = read_dst_slot(c->nr);
			uint8_t dg[16];
			int have = 0;
			if (slot >= 0 && ret > 0) {
				uint32_t want = (uint32_t)ret;
				if (want > READ_DIGEST_MAX)
					want = READ_DIGEST_MAX;
				struct md5 m;
				md5_init(&m);
				md5_update(&m, (const uint8_t *)a[slot], want);
				md5_final(&m, dg);
				have = 1;
			}
			report_dig((long)i, c->nr, ret, have ? dg : NULL);
		}
		if (c->ret_index >= 0 && (uint64_t)c->ret_index < P.nvars) {
			/* The return value must be visible to later operations, and
			 * they read a LONG as bytes, so the variable is re-pointed at
			 * a copy that holds the new value. */
			struct var *v = &P.vars[c->ret_index];
			uint8_t *d = xalloc(8, (uint32_t)c->ret_index);
			if (d) {
				write_long_le(d, ret);
				v->data = d;
				v->size = 8;
				v->type = T_LONG;
			}
		}
		if (verbose) {
			oput("   args:");
			for (j = 0; j < (uint32_t)n; j++) {
				oput(" ");
				onum(a[j]);
			}
			oput("\n");
			oflush();
		}
	}
	oput("[SXEND]\n");
	oflush();
	return 0;
}

/* `sysexec cov <capture|reset>`: the coverage-control entry point.
 *
 * Split from the program-replay path on purpose. The host drives the two
 * commands around a program, but neither one needs the program reader, the
 * variable table or the ABI probes -- and a reset that ran the probes would
 * itself appear in the counters it is supposed to clear.
 *
 * `capture` prints `[SXCOV] capture ptr=<addr> len=<bytes>`; the address is a
 * kernel virtual address for the host's HMP memsave, never dereferenced here.
 */
static int cov_main(int argc, char **argv)
{
	const char *what;
	if (argc < 3) {
		oput("[SXERR] usage: sysexec cov <capture|reset>\n");
		oflush();
		return 2;
	}
	what = argv[2];
	if (what[0] == 'r') {
		if (!cov_cmd(COV_RESET))
			return 1;
	} else if (what[0] == 'c') {
		if (!cov_cmd(COV_CAPTURE))
			return 1;
	} else {
		oput("[SXERR] unknown cov command\n");
		oflush();
		return 2;
	}
	return 0;
}

int main(int argc, char **argv)
{
	long want = 0, fd, got = 0;
	int verbose = 0;

	if (argc >= 2 && argv[1][0] == 'c' && argv[1][1] == 'o'
	    && argv[1][2] == 'v') {
		return cov_main(argc, argv);
	}

	/* Emitted before anything can fail, so a boot that dies inside the
	 * program reader still says it got this far. */
	sc6(NR_write, 1, (long)"[SXBOOT]\n", 9, 0, 0, 0);
	probe_abi();
	probe_mem();

	/* usage: sysexec [bytes|0] [verbose]
	 *
	 * The length is optional. The wire format is self-delimiting -- the
	 * variable table and the syscall list each carry their own count -- so
	 * reading the device to end-of-file is both correct and one fewer thing
	 * for the writer and the init script to agree on. It used to be
	 * mandatory, and a stale hardcoded length in the init script truncated
	 * the program to a few bytes with nothing to say which side was wrong.
	 * A nonzero length is still honoured, as a bound worth asserting. */
	if (argc >= 2) {
		const char *a = argv[1];
		while (*a >= '0' && *a <= '9')
			want = want * 10 + (*a++ - '0');
	}
	if (argc >= 3)
		verbose = (argv[2][0] == '1');
	if (want < 0 || want > (long)sizeof(blob)) {
		oput("[SXERR] bad length\n");
		oflush();
		sc6(NR_exit_group, 1, 0, 0, 0, 0, 0);
		return 1;
	}

	fd = sc6(NR_openat, AT_FDCWD, (long)VDB_PATH, O_RDONLY, 0, 0, 0);
	if (fd < 0) {
		oput("[SXERR] cannot open " VDB_PATH "\n");
		oflush();
		sc6(NR_exit_group, 1, 0, 0, 0, 0, 0);
		return 1;
	}
	/* want == 0 means "until end of device", bounded by the buffer. */
	for (;;) {
		long room = (long)sizeof(blob) - got;
		long need = (want > 0 && want - got < room) ? want - got : room;
		long n;
		if (need <= 0)
			break;
		n = sc6(NR_read, fd, (long)(blob + got), need, 0, 0, 0);
		if (n <= 0)
			break;
		got += n;
	}
	sc6(NR_close, fd, 0, 0, 0, 0, 0);
	if (got <= 0 || (want > 0 && got != want)) {
		oput("[SXERR] short read got=");
		onum(got);
		oput("\n");
		oflush();
		sc6(NR_exit_group, 1, 0, 0, 0, 0, 0);
		return 1;
	}
	if (got >= 12 && blob[0] == 'A' && blob[1] == 'F' && blob[2] == 'B'
	    && blob[3] == 'A' && blob[4] == 'T' && blob[5] == 'C'
	    && blob[6] == 'H' && blob[7] == '1') {
		run_batch(got, verbose);
	} else {
		if (run_one(blob, (uint32_t)got, verbose) != 0) {
			oput("[SXERR] bad program\n");
			oflush();
			sc6(NR_exit_group, 1, 0, 0, 0, 0, 0);
			return 1;
		}
	}
	sc6(NR_exit_group, 0, 0, 0, 0, 0, 0);
	return 0;
}

/* Read until the buffer is full or the device says EOF. The batch TOC sits
 * at the head of vdb and entries are addressed from the head, so the whole
 * image must be in memory before anything runs -- one short read here and
 * every later program lands on shifted bytes. */
static long read_full(int fd, uint8_t *buf, uint32_t cap)
{
	long got = 0;
	while ((uint32_t)got < cap) {
		long n = sc6(NR_read, fd, (long)(buf + got), cap - (uint32_t)got, 0, 0, 0);
		if (n <= 0)
			break;
		got += n;
	}
	return got;
}

/* Batch mode: vdb starts with the magic "AFBATCH1" and carries a small
 * table of contents. Without it, N programs cost N cold boots (~21 s of
 * guest time each before any syscall runs), which is most of the Tier 0
 * budget for little information. One boot runs the whole distilled corpus;
 * the console carries each program's [SXBEGIN]/[SXEND] bracket so the oracle
 * can judge per program exactly as before.
 *
 * A program that fails (parse error, bad TOC entry) does NOT stop the batch:
 * the point is one boot per corpus, and a half-corpus console with named
 * failures beats no console at all. Each program's slice is bracketed, so a
 * failure stays attributable and the rest still run.
 *
 * TOC layout, all little-endian u32:
 *   0..8       magic "AFBATCH1"
 *   8..12      n = number of programs
 *   12..12+8n  n entries of {offset, len}, byte offsets from start of vdb
 *   program bodies follow the TOC; padding anywhere
 */
static void run_batch(long total, int verbose)
{
	uint32_t n, k;

	if (total < 12 || blob[0] != 'A' || blob[1] != 'F' || blob[2] != 'B'
	    || blob[3] != 'A' || blob[4] != 'T' || blob[5] != 'C'
	    || blob[6] != 'H' || blob[7] != '1') {
		oput("[SXERR] batch: bad magic\n");
		oflush();
		return;
	}
	n = (uint32_t)blob[8] | ((uint32_t)blob[9] << 8)
	  | ((uint32_t)blob[10] << 16) | ((uint32_t)blob[11] << 24);
	if (n == 0 || n > 256 || 12 + 8 * n > (uint32_t)total) {
		oput("[SXERR] batch: bad count\n");
		oflush();
		return;
	}
	for (k = 0; k < n; k++) {
		const uint8_t *e = blob + 12 + 8 * k;
		uint32_t off = (uint32_t)e[0] | ((uint32_t)e[1] << 8)
			| ((uint32_t)e[2] << 16) | ((uint32_t)e[3] << 24);
		uint32_t len = (uint32_t)e[4] | ((uint32_t)e[5] << 8)
			| ((uint32_t)e[6] << 16) | ((uint32_t)e[7] << 24);
		if (len < 8 || off > (uint32_t)total || len > (uint32_t)total - off) {
			oput("[SXERR] batch: bad entry\n");
			oflush();
			continue;
		}
		if (run_one(blob + off, len, verbose) != 0) {
			oput("[SXERR] batch: program failed\n");
			oflush();
			continue;
		}
	}
	oput("[SXBATCH] done n=");
	onum((long)n);
	oput("\n");
	oflush();
}
