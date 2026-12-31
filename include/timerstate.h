/*
 * AdaptixBOFKit - shared state record for timer-obf / sleepmask-check.
 *
 * timer-obf stores this small record with BeaconAddValue() after a completed
 * masking run.  sleepmask-check reads it back to report the last run in the
 * current Beacon session.  No key material is stored in the record.
 */
#ifndef ADAPTIX_TIMERSTATE_H
#define ADAPTIX_TIMERSTATE_H

#include <windows.h>

#define BOF_TIMER_OBF_KEY      "AdaptixBOFKit.TimerObf.LastRun"
#define BOF_TIMER_OBF_MAGIC    0x464F4254UL  /* 'TBOF' */
#define BOF_TIMER_OBF_VERSION  1UL

typedef struct _BOF_TIMER_OBF_RECORD {
    ULONG      magic;
    ULONG      version;
    DWORD      pid;
    DWORD      completed;      /* 1 when both mask/unmask callbacks ran */
    ULONGLONG  start_tick;
    ULONGLONG  end_tick;
    DWORD      duration_ms;
    DWORD      bytes;
    DWORD      cycles;         /* completed mask/unmask cycles */
    DWORD      executed;       /* 1 when run=1 started the staged payload */
    DWORD      final_state;    /* 2 = plaintext/restored after callbacks */
    DWORD      reserved;
    ULONG_PTR  buffer;
} BOF_TIMER_OBF_RECORD;

#endif /* ADAPTIX_TIMERSTATE_H */
