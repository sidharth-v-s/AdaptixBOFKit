/*
 * bof-rop-gadget-scan [module]
 *
 * Scan the executable regions of a loaded module for common x64 ROP gadgets
 * and stack-pivot sequences.  Default module is the main executable.  Output
 * is capped to the first few addresses per gadget so it stays readable.
 *
 * Read-only.  Useful for validating exploit primitives or picking a pivot
 * before building a chain.  Byte patterns are deliberately small and generic.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

struct gadget {
    const char *name;
    const unsigned char *pat;
    int len;
};

static const unsigned char g_ret[]     = {0xc3};
static const unsigned char g_retimm[]  = {0xc2};
static const unsigned char g_poprax[]  = {0x58,0xc3};
static const unsigned char g_poprcx[]  = {0x59,0xc3};
static const unsigned char g_poprdx[]  = {0x5a,0xc3};
static const unsigned char g_poprbx[]  = {0x5b,0xc3};
static const unsigned char g_poprbp[]  = {0x5d,0xc3};
static const unsigned char g_poprsi[]  = {0x5e,0xc3};
static const unsigned char g_poprdi[]  = {0x5f,0xc3};
static const unsigned char g_leave[]   = {0xc9,0xc3};
static const unsigned char g_pivot[]   = {0x48,0x94,0xc3};
static const unsigned char g_syscall[] = {0x0f,0x05,0xc3};
static const unsigned char g_jmprax[]  = {0xff,0xe0};
static const unsigned char g_jmprcx[]  = {0xff,0xe1};
static const unsigned char g_jmprsp[]  = {0xff,0xe4};

static const struct gadget gadgets[] = {
    {"ret",                 g_ret,     1},
    {"ret imm16",           g_retimm,  1},
    {"pop rax; ret",        g_poprax,  2},
    {"pop rcx; ret",        g_poprcx,  2},
    {"pop rdx; ret",        g_poprdx,  2},
    {"pop rbx; ret",        g_poprbx,  2},
    {"pop rbp; ret",        g_poprbp,  2},
    {"pop rsi; ret",        g_poprsi,  2},
    {"pop rdi; ret",        g_poprdi,  2},
    {"leave; ret",          g_leave,   2},
    {"xchg rax,rsp; ret",   g_pivot,   3},
    {"syscall; ret",        g_syscall, 3},
    {"jmp rax",             g_jmprax,  2},
    {"jmp rcx",             g_jmprcx,  2},
    {"jmp rsp",             g_jmprsp,  2}
};

static int exec_protect(DWORD p)
{
    DWORD base = p & 0xff;
    return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ ||
           base == PAGE_EXECUTE_READWRITE || base == PAGE_EXECUTE_WRITECOPY;
}

void go(char *args, int alen)
{
    datap parser;
    char *name = "";
    int nlen = 0;
    HMODULE mod;
    MODULEINFO info;
    unsigned char *base, *end, *p;
    unsigned long long counts[sizeof(gadgets) / sizeof(gadgets[0])];
    unsigned char *samples[sizeof(gadgets) / sizeof(gadgets[0])][3];
    int i, k;

    BeaconDataParse(&parser, args, alen);
    name = BeaconDataExtract(&parser, &nlen);
    if (!name || !name[0]) name = NULL;

    mod = name ? KERNEL32$GetModuleHandleA(name)
               : KERNEL32$GetModuleHandleA(NULL);
    if (!mod) {
        bof_error_win32("GetModuleHandle", KERNEL32$GetLastError(),
                        "cannot open the module");
        bof_error_context("module", name ? name : "(main)");
        return;
    }
    bof_memzero(&info, sizeof(info));
    if (!PSAPI$GetModuleInformation(KERNEL32$GetCurrentProcess(), mod,
                                    &info, sizeof(info))) {
        bof_error_win32("GetModuleInformation", KERNEL32$GetLastError(),
                        "cannot query the module range");
        return;
    }

    bof_memzero(counts, sizeof(counts));
    bof_memzero(samples, sizeof(samples));

    base = (unsigned char *)info.lpBaseOfDll;
    end = base + info.SizeOfImage;
    p = base;

    while (p < end) {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T q = KERNEL32$VirtualQuery(p, &mbi, sizeof(mbi));
        unsigned char *rstart, *rend;
        if (q != sizeof(mbi)) break;
        rstart = (unsigned char *)mbi.BaseAddress;
        rend = rstart + mbi.RegionSize;
        if (rend <= p) break;
        if (mbi.State == MEM_COMMIT && exec_protect(mbi.Protect)) {
            unsigned char *s;
            if (rstart < base) rstart = base;
            if (rend > end) rend = end;
            for (s = rstart; s + 4 <= rend; s++) {
                for (i = 0; i < (int)(sizeof(gadgets) / sizeof(gadgets[0])); i++) {
                    if (gadgets[i].len == 1) {
                        if (*s != gadgets[i].pat[0]) continue;
                    } else if (bof_memcmp(s, gadgets[i].pat,
                                          (unsigned int)gadgets[i].len) != 0) {
                        continue;
                    }
                    if (counts[i] < 3)
                        samples[i][counts[i]] = s;
                    counts[i]++;
                }
            }
        }
        p = rend;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "================ ROP gadget scan ================\n");
    BeaconPrintf(CALLBACK_OUTPUT, "[*] module: %s base=%p size=0x%lx\n",
                 name ? name : "(main)", base, (unsigned long)info.SizeOfImage);

    for (i = 0; i < (int)(sizeof(gadgets) / sizeof(gadgets[0])); i++) {
        BeaconPrintf(CALLBACK_OUTPUT, "  %-20s %8llu", gadgets[i].name, counts[i]);
        for (k = 0; k < 3 && k < (int)counts[i]; k++)
            BeaconPrintf(CALLBACK_OUTPUT, "  %p", samples[i][k]);
        BeaconPrintf(CALLBACK_OUTPUT, "\n");
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] addresses are process-local; ASLR applies per boot\n");
}
