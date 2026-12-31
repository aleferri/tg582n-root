/* Minimal Linux 2.6.30 MIPS kernel module to read the raw flash via
 * exported bcm_flash_read(), copying the result to a user buffer supplied
 * as a module parameter (buf=0x...).  Built without kernel headers. */
typedef unsigned long u32;
typedef long long s64;

struct kernel_param {
	const char *name;
	unsigned int perm;
	int (*set)(const char *val, const struct kernel_param *kp);
	int (*get)(char *buf, const struct kernel_param *kp);
	void *arg;
};

extern int bcm_flash_read(s64 from, unsigned long len, unsigned long *retlen, void *buf);
extern void __copy_user(void *to, const void *from, unsigned long len);
extern int printk(const char *fmt, ...);
extern int param_set_ulong(const char *val, const struct kernel_param *kp);
extern int param_get_ulong(char *buf, const struct kernel_param *kp);

#define KPARAM(name, var) \
	static const char __pname_##name[] = #name; \
	static struct kernel_param __kp_##name \
		__attribute__((section("__param"), used, aligned(4))) = { \
			__pname_##name, 0, param_set_ulong, param_get_ulong, (void *)&var \
		}

static unsigned long p_buf;
static unsigned long p_len = 0x20000;
static unsigned long p_off = 0;

KPARAM(buf, p_buf);
KPARAM(len, p_len);
KPARAM(off, p_off);

static const char modinfo_vermagic[] __attribute__((section(".modinfo"), used, aligned(1))) =
	"vermagic=2.6.30 mod_unload MIPS32_R1 32BIT ";
static const char modinfo_license[] __attribute__((section(".modinfo"), used, aligned(1))) =
	"license=Proprietary";
static const char modinfo_desc[] __attribute__((section(".modinfo"), used, aligned(1))) =
	"description=raw flash dump via bcm_flash_read";
static const char modinfo_dep[] __attribute__((section(".modinfo"), used, aligned(1))) =
	"depends=";
static const char modinfo_parm_buf[] __attribute__((section(".modinfo"), used, aligned(1))) =
	"parm=buf:user buffer address";
static const char modinfo_parm_len[] __attribute__((section(".modinfo"), used, aligned(1))) =
	"parm=len:bytes to read";
static const char modinfo_parm_off[] __attribute__((section(".modinfo"), used, aligned(1))) =
	"parm=off:flash offset";

static unsigned char flash_buf[0x20000];

int init_module(void)
{
	unsigned long got = 0;
	unsigned long len = p_len;
	int rc;

	if (!p_buf || len == 0 || len > sizeof(flash_buf))
		return -22;
	rc = bcm_flash_read((s64)p_off, len, &got, flash_buf);
	printk("flashdump: read off=0x%llx len=%lu got=%lu rc=%d\n",
	       p_off, len, got, rc);
	if (got == 0)
		return -5;
	__copy_user((void *)p_buf, flash_buf, got);
	return 0;
}

void cleanup_module(void)
{
}

struct fake_module {
	char pad0[12];
	char name[56];
	char pad1[0xbc - 12 - 56];
	int (*init)(void);
	char pad2[0x100 - 0xbc - 4];
	void (*exit)(void);
	char pad3[0x108 - 0x100 - 4];
};
_Static_assert(sizeof(struct fake_module) == 0x108, "bad module size");

struct fake_module __this_module
	__attribute__((section(".gnu.linkonce.this_module"), aligned(4))) = {
		.name = "flashdump",
		.init = init_module,
		.exit = cleanup_module,
	};
