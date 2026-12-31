/* Raw-syscall MIPS helper: load flashdump.ko passing a fixed user buffer,
 * then write the copied CFE bytes to /var/tmp/cfe.bin. */
typedef unsigned int u32;
typedef unsigned long ulong;

static long last_errno;

static long sys4(long n, long a, long b, long c, long d)
{
	register long v0 __asm__("$2") = n;
	register long a0 __asm__("$4") = a;
	register long a1 __asm__("$5") = b;
	register long a2 __asm__("$6") = c;
	register long a3 __asm__("$7") = d;
	__asm__ volatile("syscall"
		: "+r"(v0), "+r"(a0), "+r"(a1), "+r"(a2), "+r"(a3)
		:
		: "$1", "$3", "$8", "$9", "$10", "$11", "$12", "$13",
		  "$14", "$15", "$24", "$25", "memory");
	if (a3) {
		last_errno = (v0 < 0) ? -v0 : v0;
		return -1;
	}
	return v0;
}

static char modbuf[0x10000];
static unsigned char cfe_buf[0x20000];

static long slen(const char *s)
{
	long n = 0;
	while (s[n]) n++;
	return n;
}

static void wr(int fd, const char *s)
{
	long n = slen(s);
	while (n > 0) {
		long r = sys4(4004, fd, (long)s, n, 0);
		if (r <= 0) break;
		s += r; n -= r;
	}
}

static void wdec(int fd, long v)
{
	char b[24]; int i = 0; char t[24]; int j = 0;
	if (v < 0) { wr(fd, "-"); v = -v; }
	if (v == 0) t[j++] = '0';
	while (v > 0) { t[j++] = '0' + (v % 10); v /= 10; }
	while (j > 0) b[i++] = t[--j];
	b[i] = 0; wr(fd, b);
}

static void whex(int fd, ulong v)
{
	static const char hx[] = "0123456789abcdef";
	char b[12]; int i = 0;
	wr(fd, "0x");
	b[i++] = '0'; b[i++] = 'x'; /* not used */
	/* print 8 hex digits */
	int k;
	for (k = 7; k >= 0; k--) {
		char c = hx[(v >> (k * 4)) & 0xf];
		wr(fd, &c); /* one byte at a time */
	}
	(void)b; (void)i;
}

static void lognum(const char *label, long v)
{
	wr(1, label);
	if (v < 0) { wr(1, "-"); v = -v; }
	wdec(1, v);
	wr(1, "\n");
}

static void append_str(char *dst, int *pos, const char *s)
{
	while (*s) dst[(*pos)++] = *s++;
}

static void append_dec(char *dst, int *pos, unsigned long v)
{
	char t[24]; int j = 0;
	if (v == 0) t[j++] = '0';
	while (v > 0) { t[j++] = '0' + (v % 10); v /= 10; }
	while (j > 0) dst[(*pos)++] = t[--j];
}

void _start(void)
{
	static const char modpath[] = "/var/tmp/flashdump.ko";
	static const char outpath[] = "/var/tmp/cfe.bin";
	static const char modname[] = "flashdump";
	char args[80];
	int pos = 0;
	long fd, n, total = 0;
	static char tmp[4096];

	fd = sys4(4005, (long)modpath, 0, 0, 0);
	if (fd < 0) {
		lognum("open module failed errno=", last_errno);
		sys4(4001, 1, 0, 0, 0);
	}
	while (total < (long)sizeof(modbuf)) {
		n = sys4(4003, fd, (long)(modbuf + total), sizeof(modbuf) - total, 0);
		if (n < 0) {
			lognum("read module failed errno=", last_errno);
			sys4(4001, 2, 0, 0, 0);
		}
		if (n == 0) break;
		total += n;
	}
	sys4(4006, fd, 0, 0, 0);
	lognum("module bytes=", total);

	append_str(args, &pos, "buf=");
	append_dec(args, &pos, (unsigned long)cfe_buf);
	append_str(args, &pos, " len=");
	append_dec(args, &pos, (unsigned long)sizeof(cfe_buf));
	append_str(args, &pos, " off=0");
	args[pos] = 0;

	last_errno = 0;
	n = sys4(4128, (long)modbuf, total, (long)args, 0); /* init_module */
	lognum("init_module rc=", n);
	if (n < 0)
		lognum("init_module errno=", last_errno);
	/* Unload the module again if it loaded. */
	sys4(4129, (long)modname, 0, 0, 0); /* delete_module */

	fd = sys4(4005, (long)outpath, 0x301, 0644, 0);
	if (fd < 0) {
		lognum("open cfe.bin failed errno=", last_errno);
		sys4(4001, 3, 0, 0, 0);
	}
	total = 0;
	while (total < (long)sizeof(cfe_buf)) {
		n = sys4(4004, fd, (long)(cfe_buf + total), sizeof(cfe_buf) - total, 0);
		if (n <= 0) {
			lognum("write cfe.bin failed errno=", last_errno);
			sys4(4001, 4, 0, 0, 0);
		}
		total += n;
	}
	sys4(4006, fd, 0, 0, 0);
	lognum("wrote cfe bytes=", total);
	(void)tmp; (void)whex;
	sys4(4001, 0, 0, 0, 0);
	for (;;) {}
}
