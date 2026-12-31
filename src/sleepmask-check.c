/*
 * bof-sleepmask-check
 *
 * Readiness and status diagnostic for the timer-queue sleep-mask primitive:
 *   - verifies the timer-queue APIs resolve in kernel32,
 *   - runs a short CreateTimerQueueTimer callback round-trip,
 *   - reads the last BOF_TIMER_OBF_RECORD stored by bof-timer-obf.
 *
 * This does NOT install or detect a live Beacon sleepmask; bof-timer-obf only
 * masks its own staged payload buffer.  Use this BOF to confirm timer callback
 * delivery works and to inspect the most recent staged masking run.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "timerstate.h"

static VOID WINAPI probe_cb(PVOID param, BOOLEAN fired)
{
    (void)fired;
    if (param) (void)KERNEL32$SetEvent((HANDLE)param);
}

static int timer_self_test(ULONGLONG *elapsed_ms)
{
    HANDLE ev = NULL, q = NULL, timer = NULL;
    DWORD wait_rc = WAIT_FAILED;
    ULONGLONG start = 0;

    ev = KERNEL32$CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!ev) return 0;
    q = KERNEL32$CreateTimerQueue();
    if (!q) {
        KERNEL32$CloseHandle(ev);
        return 0;
    }
    start = (ULONGLONG)KERNEL32$GetTickCount64();
    if (!KERNEL32$CreateTimerQueueTimer(&timer, q, probe_cb, ev,
                                        15, 0, WT_EXECUTEONLYONCE)) {
        (void)KERNEL32$DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE);
        KERNEL32$CloseHandle(ev);
        return 0;
    }
    wait_rc = KERNEL32$WaitForSingleObject(ev, 2000);
    if (elapsed_ms)
        *elapsed_ms = (ULONGLONG)KERNEL32$GetTickCount64() - start;
    (void)KERNEL32$DeleteTimerQueueEx(q, INVALID_HANDLE_VALUE);
    KERNEL32$CloseHandle(ev);
    return wait_rc == WAIT_OBJECT_0;
}

void go(char *args, int alen)
{
    HMODULE k32;
    const char *apis[] = {
        "CreateTimerQueue", "CreateTimerQueueTimer",
        "DeleteTimerQueueEx", "DeleteTimerQueueTimer"
    };
    unsigned int i, resolved = 0;
    ULONGLONG elapsed = 0;
    int ready;
    BOF_TIMER_OBF_RECORD *rec;
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "================ Sleep-mask / timer readiness ================\n");

    k32 = KERNEL32$GetModuleHandleA("kernel32.dll");
    if (!k32) {
        bof_error_win32("GetModuleHandle(kernel32.dll)",
                        KERNEL32$GetLastError(),
                        "kernel32 is not loaded");
        return;
    }
    BeaconPrintf(CALLBACK_OUTPUT, "[*] timer queue exports in kernel32.dll:\n");
    for (i = 0; i < sizeof(apis) / sizeof(apis[0]); i++) {
        FARPROC fn = KERNEL32$GetProcAddress(k32, apis[i]);
        if (fn) resolved++;
        BeaconPrintf(CALLBACK_OUTPUT, "      %-24s %s\n", apis[i],
                     fn ? "present" : "MISSING");
    }

    ready = timer_self_test(&elapsed);
    if (ready) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[+] timer callback self-test: READY (callback fired in %llu ms)\n",
                     (unsigned long long)elapsed);
    } else {
        bof_error_win32("CreateTimerQueueTimer(self-test)",
                        KERNEL32$GetLastError(),
                        "timer callback round-trip failed");
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[-] timer callback self-test: NOT READY\n");
    }
    if (resolved != sizeof(apis) / sizeof(apis[0]))
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[!] one or more timer APIs are missing; timer-obf may fail\n");

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] last timer-obf record (same Beacon session):\n");
    rec = (BOF_TIMER_OBF_RECORD *)BeaconGetValue(BOF_TIMER_OBF_KEY);
    if (!rec) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      none (run bof-timer-obf first)\n");
    } else if (!bof_mem_readable(rec) ||
               rec->magic != BOF_TIMER_OBF_MAGIC ||
               rec->version != BOF_TIMER_OBF_VERSION) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      invalid/stale record pointer %p\n", rec);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      pid          : %lu%s\n", (unsigned long)rec->pid,
                     rec->pid == KERNEL32$GetCurrentProcessId()
                         ? "" : " [different process]");
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      completed    : %s\n",
                     rec->completed ? "yes" : "no");
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      bytes        : %lu\n", (unsigned long)rec->bytes);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      cycles       : %lu\n", (unsigned long)rec->cycles);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      duration ms  : %lu\n",
                     (unsigned long)rec->duration_ms);
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      final state  : %s\n",
                     rec->final_state == 2 ? "restored/plaintext" :
                     rec->final_state == 1 ? "MASKED" : "unknown");
        BeaconPrintf(CALLBACK_OUTPUT,
                     "      executed     : %s\n",
                     rec->executed ? "yes" : "no");
        if (rec->buffer) {
            int alive = bof_mem_readable((const void *)rec->buffer);
            BeaconPrintf(CALLBACK_OUTPUT,
                         "      staged buffer: %p (%s)\n",
                         (void *)rec->buffer,
                         alive ? "still resident" : "not resident");
        }
        if (!rec->completed || rec->final_state != 2)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "      [!] last run did not restore the staged buffer cleanly\n");
    }

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] timer-obf masks staged payload buffers only; this kit does "
                 "not patch live Beacon memory\n");
}
