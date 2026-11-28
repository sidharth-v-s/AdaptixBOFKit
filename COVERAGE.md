# Coverage vs. `bofs.md`

`bofs.md` is a catalog of **241 entries** aggregated from many third-party
repositories, with duplicates and multi-BOF suites. This file maps every row to
either a native command in AdaptixBOFKit or the upstream project that provides
it.

- **Native** — implemented in this kit (see `src/`, registered in the `.axs`).
- **Native (partial)** — a native command covers the common case; the upstream
  tool is still better for the full feature set.
- **Upstream** — a separate, substantial project (license, size, or technique).

Summary: **163 native**, **41 partially native**, **81 upstream-only** (285 rows).

> Commands are shown with their `bof-` prefix. See `README.md` for arguments.
>
> One command can satisfy several catalog rows (for example `bof-hashfile`
> covers `md5`, `sha1` and `sha256`; the Defender commands `bof-enumexclusions`,
> `bof-add-exclusion` and `bof-delexclusion` cover `EnumExclusions`,
> `AddExclusion` and `DelExclusion`; `bof-svc-create`, `bof-sc-config`,
> `bof-sc-start` and `bof-sc-stop` cover `SCCreate`, `SCConfig`, `SCStart`
> and `SCStop`). The native row count below therefore is not the same as the
> number of compiled objects (246 objects, 278 registered commands).

## 🔍 Reconnaissance & Situational Awareness

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `whoami` | Native | `bof-whoami` |
| `env` | Native | `bof-env` |
| `ipconfig` | Native | `bof-ipconfig` |
| `arp` | Native | `bof-arp` |
| `netstat` | Native | `bof-netstat` |
| `routeprint` | Native | `bof-routeprint` |
| `listpipes` | Native | `bof-listpipes` |
| `listmods [pid]` | Native | `bof-listmods` |
| `driversigs` | Native | `bof-driversigs` |
| `enum_filter_driver` | Native | `bof-filterdrivers` |
| `enumLocalSessions` | Native | `bof-sessions` |
| `windowlist` | Native | `bof-windowlist` |
| `resources` | Native | `bof-resources` |
| `uptime` | Native | `bof-uptime` |
| `locale` | Native | `bof-locale` |
| `get_session_info` | Native | `bof-sessioninfo` |
| `get_password_policy [host]` | Native | `bof-passwordpolicy` |
| `useridletime` | Native | `bof-useridletime` |
| `wmi_query` | Native | `bof-wmi_query` |
| `tasklist [opt:server]` | Native | `bof-tasklist` (command lines via NtQueryInformationProcess/PEB) |
| `sc_enum` | Native | `bof-scenum` |
| `schtasksenum` | Native | `bof-schtasksenum` (`schtasks enum`) |
| `schtasksquery [taskpath]` | Native | `bof-schtasksquery` (`schtasks query`) |
| `reg_query` | Native | `bof-regquery` |
| `reg_query_recursive` | Native | `bof-regqueryrec` |
| `vssenum` | Native | `bof-vssenum` |
| `adv_audit_policies` | Native | `bof-auditpol` |
| `findLoadedModule` | Native | `bof-findmodule` |
| `sha1 / sha256 / md5` | Native | `bof-hashfile (bof-md5/bof-sha1/bof-sha256)` |
| `cacls [filepath]` | Native | `bof-cacls` |
| `dir [directory] [/s]` | Native | `bof-dir` |
| `whereami` | Native | `bof-whereami` |

## 🌐 Network / Host Enumeration

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `netview` | Native | `bof-netview` |
| `netshares [host]` | Native | `bof-netshares` |
| `netsession [host]` | Native | `bof-netsession` |
| `netloggedon [host]` | Native | `bof-netloggedon` |
| `netGroupList [domain]` | Native | `bof-domaingroups` |
| `netGroupListMembers [group]` | Native | `bof-netgroupmembers` |
| `netLocalGroupList [server]` | Native | `bof-netlocalgroups` |
| `netLocalGroupListMembers` | Native | `bof-netlocalgroupmembers` |
| `nettime [host]` | Native | `bof-nettime` |
| `netuse_list` | Native | `bof-netuse-list` |
| `netuse_add` | Native | `bof-netuse` |
| `probe [host] [port]` | Native | `bof-probe` |
| `nslookup [host]` | Native | `bof-nslookup` |
| `listdns` | Native | `bof-listdns` |
| `portscanbof` | Native | `bof-portscan` |
| `NBTscan-BOF` | Native | `bof-nbtscan` |
| `Smbinfo` | Native | `bof-smbinfo` |
| `EnumWebClient` | Native | `bof-enumwebclient` |

## 🏛️ Active Directory / Domain Enumeration

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `ldapsearch` | Native | `bof-ldapsearch` |
| `ldapsecuritycheck` | Native | `bof-ldapsecuritycheck` |
| `Domaininfo` | Native | `bof-domaininfo` |
| `ReconAD` | Upstream | outflanknl/C2-Tool-Collection |
| `netuser [user]` | Native | `bof-netuser` |
| `regsession` | Native | `bof-regsession` |
| `FindObjects` | Native | `bof-findobjects` (named mutants/events/semaphores/modules) + `bof-findmodule` |
| `AddMachineAccount` | Native | `bof-addmachineaccount` |
| `LDAP-Bof-Collection` | Native (partial) | `bof-ldapsearch (generic)` |
| `PhantomLDAP` | Upstream | `sp4r1ng/PhantomLDAP` |
| `ADWS-BOF` | Upstream | `e-fin/ADWS-BOF` |
| `ScriptSentry-BOF` | Upstream | `An0nUD4Y/ScriptSentry-BOF` |
| `AdaptixBOFs (DNS)` | Upstream | `ADHDMurky/AdaptixBOFs` |
| `dnstool-bof` | Native (partial) | `bof-dnsdump` (AD-integrated zones over LDAP) |
| `DNSRPC-BOF` | Upstream | `Paradoxis/DNSRPC-BOF` |
| `EnumShares` | Native | `bof-netshares` |
| `EnumSysmon` | Native | `bof-enumsysmon` |
| `EnumWSC` | Native (partial) | `bof-edrrecon (heuristic)` |
| `EnumSecProducts` | Native (partial) | `bof-edrrecon (heuristic)` |
| `Adaptix-EDR-Recon` | Native | `bof-edrrecon` |
| `netGroupListMembers2 / netsession2` | Native | `bof-netgroupmembers` |

## 🔑 Credential Dumping & Access

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `nanodump` | Upstream | `fortra/nanodump` |
| `procdump` | Native | `bof-procdump` |
| `SheepClone` | Upstream | `SnoopJesus420/SheepClone` |
| `SilentLsassDump` | Upstream | see bofs.md entry |
| `PPLDump_BOF` | Upstream | `EspressoCake/PPLDump_BOF` |
| `WerDump` | Upstream | `M1ndo/WerDump` |
| `GhostKatz` | Upstream | `RainbowDynamix/GhostKatz` |
| `kslkatz_bof` | Upstream | `Muz1K1zuM/kslkatz_bof` |
| `get_dpapi_system` | Native | `bof-dpapissystem` |
| `reg_save / BOF-RegSave` | Native | `bof-regsave` |
| `RawHive` | Upstream | `nmht3t/RawHive` |
| `UnderlayCopy_bof` | Upstream | `Muz1K1zuM/UnderlayCopy_bof` |
| `LSAdump-BOF` | Native (partial) | `bof-lsasecrets` (LsaRetrievePrivateData; no offline hive parsing) |
| `DCSync-Bof` | Native (partial) | `bof-dacledit dcsync` (writes replication ACEs; replication itself upstream) |
| `dcsync-bof` | Native (partial) | `bof-dacledit dcsync` (grants DCSync rights; replication itself upstream) |
| `dumpguard_bof` | Upstream | `0xedh/dumpguard_bof` |
| `CredManBOF` | Native | `bof-credman` |
| `VaultDumpBOF` | Native | `bof-vaultdump-full` (VaultGetItem authenticators) + `bof-vaultdump` (metadata) |
| `DPAPI_BOF` | Native (partial) | `bof-dpapimasterkey` (password-based masterkey decrypt) |
| `chryzsh/redteam-bofs` | Upstream | `chryzsh/redteam-bofs` |
| `ChromeKatz` | Upstream | see bofs.md entry |
| `EdgeDumper` | Upstream | `AlexLinov/Edge-Dumper` |
| `chrome-abe-decryption-bof` | Native | `bof-dpapi-chrome-v20` (IElevator APPB unwrap + v20 AES-GCM) + `bof-chromecreds-abe` |
| `firefoxdump` | Upstream | `mrrobot1o1/firefoxdump` |
| `teams-cookies-bof` | Upstream | `TierZeroSecurity/...` |
| `Cookie-Monster-BOF` | Upstream | `KingOfTheNOPs/cookie-monster` |
| `slack_cookie` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `office_tokens` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `lastpass` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `NoteThief` | Native | `bof-notethief` |
| `WiFiPasswords` | Native | `bof-wifi` |
| `dumpwifi` | Native | `bof-wifi` |
| `ClipboardStealBOF` | Native | `bof-clipboard` |
| `ClipboardHistoryThief-BOF` | Upstream | `matsmi7h/...` |
| `LSAWhisperer-BOF` | Upstream | `Art-Fakt/LSAWhisperer-BOF` |
| `certdump` | Native | `bof-certdump` |
| `aad-bofs` | Upstream | `kozmer/aad-bofs` |
| `get_azure_token` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `BAADTokenBroker` | Upstream | `temp43487580/...` |
| `dpapiblobdec` | Native | `bof-dpapiblobdec` (hex DPAPI blob) |
| `chromecreds` | Native | `bof-chromecreds` (legacy DPAPI) + `bof-chromecreds-abe` + `bof-dpapi-chrome-v20` (v20) |
| `recentfiles` | Native (partial) | `bof-recentfiles` (Recent LNKs, CFB jump-list LNK streams and DestList paths; IDList-only targets unresolved) |
| `sshagentkeys` | Native (partial) | `bof-sshagentkeys` (public identities only; agent never exposes private keys) |
| `vaultdump` | Native (partial) | `bof-vaultdump` (metadata) + `bof-vaultdump-full` (authenticators) |

## 🎫 Kerberos Attacks

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `Kerbeus-BOF` | Upstream | `RalfHacker/Kerbeus-BOF` |
| `nanorobeus` | Upstream | `wavvs/nanorobeus` |
| `Kerberoast` | Native (partial) | `bof-kerberoast` (enumerates targets) + `bof-spnroast` (requests tickets with the current TGT) |
| `BofRoast` | Upstream | `cube0x0/BofRoast` |
| `tgtdelegation` | Native | `bof-tgtdeleg` (SSPI delegation + KRB-CRED submit) |
| `Klist` | Native | `bof-klist` |
| `KerbHash` | Native | `bof-kerbhash` |
| `SprayAD` | Upstream | outflanknl/C2-Tool-Collection |
| `ESC1-unPAC` | Upstream | `RayRRT/ESC1-unPAC` |
| `Timeroast-BOF` | Upstream | `Udayveer17/Timeroast-BOF` |
| `purpleranges/bofs (gmsa-readpwd)` | Native | `bof-groupmanagedpw` (MSDS_MANAGEDPASSWORD_BLOB -> NTLM) |
| `tgt-monitor-bof` | Upstream | `jakobfriedl/...` |
| `spnroast` | Native | `bof-spnroast` (SSPI TGS request -> hashcat 13100/19600/19700) |
| `asreproast` | Native | `bof-asreproast` (finds `DONT_REQ_PREAUTH` accounts) |

## 📜 ADCS (Certificate Services) Attacks

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `adcs_enum` | Native | `bof-adcs_enum` |
| `adcs_enum_com` | Native | `bof-adcs_enum_com` (alias) |
| `adcs_enum_com2` | Native | `bof-adcs_enum_com2` (alias) |
| `adcs_request` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `adcs_request_on_behalf` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `CVE-2022-26923` | Upstream | outflanknl/C2-Tool-Collection |
| `ESC1-unPAC` | Upstream | `RayRRT/ESC1-unPAC` |
| `add-rbcd-bof-fix` | Native | `bof-rbcd` (`msDS-AllowedToActOnBehalfOfOtherIdentity`) |
| `OSEP-ENUM` | Native (partial) | `bof-ldapsearch (generic)` |

## 🔺 Privilege Escalation

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `PrivKit` | Native (partial) | `bof-privkit` (token/UAC/autologon/unquoted-path triage; not the full PrivKit feature set) |
| `UAC-BOF-Bonanza` | Native (partial) | `bof-uacbypass` (HKCU ms-settings fodhelper/computerdefaults) |
| `SigmaPotato-BOF` | Upstream | `m4rvxpn/SigmaPotato-BOF` |
| `PrintSpoofer-BOF` | Native (partial) | `bof-printspoofer` (SpoolSS coercion + pipe impersonation) |
| `GodPotatoBOF-Sliver` | Upstream | see bofs.md entry |
| `EnableEFS` | Native | `bof-enableefs` |
| `MS16-032-BOF` | Upstream | `curtishoughton/...` |
| `get_priv` | Native | `bof-tokenpriv` |
| `WdToggle` | Native | `bof-wdtoggle` (`MSFT_MpPreference::Set`, optional timed re-enable) |
| `Lapsdump` | Native | `bof-lapsdump` |
| `PetitPotam` | Upstream | outflanknl/C2-Tool-Collection |
| `Ada-PoisonKiller-BOF` | Upstream | `JohnRyk/...` |
| `NOFILTER-NFEXEC` | Upstream | `y637F9QQ2x/...` |
| `Vipere (lpe_vs_bootstrap_bof)` | Upstream | `0xaled/Vipere` |
| `BadTakeover-BOF` | Upstream | `logangoins/...` |
| `Set-Password-Auth-BOF` | Upstream | `0xGunrunner/...` |
| `make_token` | Native | `bof-maketoken` (plaintext logon + impersonation) |
| `steal_token` | Native | `bof-stealtoken` (duplicate a process token) |
| `revert_token` | Native | `bof-reverttoken` (`RevertToSelf`) |
| `list_impersonation` | Native | `bof-listimpersonation` |
| `getsystem-svc` | Native (partial) | `bof-getsystem-svc` (pipe server + optional self-coercion; no SYSTEM command stage) |

## 🚶 Lateral Movement

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `CobaltStrike-BOF (DCOM)` | Upstream | `Yaxser/CobaltStrike-BOF` |
| `CobaltStrike-BOF (WMI)` | Upstream | `Yaxser/CobaltStrike-BOF` |
| `shspawnas` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `Adaptix-inject-auto` | Native (partial) | `bof-inject` |
| `SeDebugPrivilege-BOF` | Native (partial) | `bof-tokenpriv + bof-inject` |
| `cSessionHop` | Upstream | `jhalon/cSessionHop` |
| `ExecuteCrossSession` | Native (partial) | `bof-executesession (WTS token, not COM)` |
| `StartWebClient` | Native | `bof-startwebclient` (`svcctl start WebClient`) |
| `make_token_cert` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `netuse_add` | Native | `bof-netuse` |
| `smbexec` | Native | `bof-smbexec` (temporary SCM service) |
| `wmiexec` | Native | `bof-wmiexec` (`Win32_Process::Create`) |
| `dcomexec` | Native | `bof-dcomexec` (Shell.Application DCOM) |
| `scshell` | Native | `bof-scshell` (reconfigure an existing service) |
| `winrm-exec` | Native (partial) | `bof-winrm-exec` (native WS-Man over WinHTTP: Create/Command/Receive/Delete) |

## 💉 Code Injection & In-Memory Execution

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `InjectPoolParty` | Upstream | REDMED-X/OperatorsKit |
| `PoolParty-BOF` | Upstream | `An0nUD4Y/PoolParty-BOF` |
| `Cryo` | Upstream | `seraphimprotocol/Cryo` |
| `BOF-APC-HOLLOW` | Upstream | `le-jordon/BOF-APC-HOLLOW` |
| `sw2-secinject` | Upstream | `ScriptIdiot/...` |
| `No-Consolation` | Upstream | `fortra/No-Consolation` |
| `CLR-Stomp` | Upstream | `nettitude/CLR-Stomp` |
| `InlineExecute-Assembly` | Upstream | see bofs.md entry |
| `BOF_RunPe` | Upstream | `NtDallas/BOF_RunPe` |
| `BOF_Spawn` | Upstream | `NtDallas/BOF_Spawn` |
| `shellwindows-BOF` | Upstream | `Beautifu1Boy-Official/...` |
| `APC injection` | Native | `bof-injectapc` (queue user APC) |
| `NtCreateThreadEx injection` | Native | `bof-injectthread` |
| `EarlyBird` | Native | `bof-earlybird` (APC before entry point) |
| `GhostWrite` | Native | `bof-ghostwrite` (section-backed write) |

## 🕵️ Defense Evasion

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `unhook-bof` | Native (partial) | `bof-unhook (ntdll sections only)` |
| `finduserhooks-bof` | Native | `bof-finduserhooks` |
| `blind` | Native | `bof-amsipatch/bof-etwpatch` |
| `BOF-BYPASSING-AMSI-AND-ETW` | Native | `bof-amsipatch/bof-etwpatch` |
| `etw` | Native | `bof-etwpatch` |
| `SilenceSysmon` | Native (partial) | `bof-etwpatch` |
| `BlindEventlog` | Native | `bof-blindeventlog` |
| `AddExclusion` | Native | `bof-add-exclusion` |
| `DelExclusion` | Native | `bof-delexclusion` |
| `EnumExclusions` | Native | `bof-enumexclusions` |
| `SafeHarbor-BOF` | Native (partial) | `bof-safeharbor (heuristic)` |
| `SilentHarbor-BOF` | Upstream | `ibaiC/SilentHarbor-BOF` |
| `DllComHijacking` | Upstream | REDMED-X/OperatorsKit |
| `DllEnvHijacking` | Native (partial) | `bof-dllhijack` (service/AppInit writable-dir scan) |
| `VulnDriverScan-BOF` | Native | `bof-vulndrivers` |
| `EnumRWX` | Native | `bof-enumrwx` |
| `ClearEventlogBOF` | Native | `bof-cleareventlog` |
| `HideFile` | Native | `bof-hidefile` |
| `ppidspoof` | Native | `bof-ppidspoof` (parent-process attribute) |
| `blockdlls` | Native | `bof-blockdlls` (non-Microsoft DLL mitigation) |
| `acldeny` | Native | `bof-acldeny` (deny ACE on a file or key) |
| `timestomp` | Native | `bof-timestomp` (`SetFileTime`; MFT `$FILE_NAME` unchanged) |
| `schtaskshide` | Native | `bof-schtaskshide` (deny Users read on a task) |
| `patchwow64` | Native | `bof-patchwow64` (restore WOW64 module sections from disk) |
| `handlestrip` | Native (partial) | `bof-handlestrip` (close foreign VM_READ handles; needs PROCESS_DUP_HANDLE) |
| `aclprotect` | Native | `bof-aclprotect` (process DACL to SYSTEM; `restore` for NULL DACL) |

## 💾 Persistence

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `AddTaskScheduler` | Native | `bof-AddTaskScheduler` (`schtasks create`) |
| `DelTaskScheduler` | Native | `bof-DelTaskScheduler` (`schtasks delete`) |
| `schtaskscreate` | Native | `bof-schtaskscreate` (`schtasks create`) |
| `ghost_task` | Native | `bof-ghost-task` (register then deny Users read) |
| `RegistryPersistence` | Native | `bof-runkey` |
| `reg_set` | Native | `bof-regset` |
| `reg_delete` | Native | `bof-regdelete` |
| `sc_create` | Native | `bof-svc-create` |
| `sc_config / sc_start / sc_stop` | Native | `bof-sc-config/bof-sc-start/bof-sc-stop` |
| `COM-Hunter` | Native | `bof-comhunter` |
| `TrustMeBOF` | Native (partial) | `bof-trustme (register/unregister; not all 8 BOFs)` |
| `PersisTask-BOF-AdaptixC2` | Upstream | `giovannicolonna/...` |
| `LNKgenerator-BOF` | Native | `bof-lnkgenerator` |
| `AddFirewallRule` | Native | `bof-addfirewallrule` |
| `AddLocalCert` | Native | `bof-addlocalcert` |
| `wmisubscription` | Native | `bof-wmisubscription` (permanent WMI filter/consumer/binding) |
| `ifeo` | Native | `bof-ifeo` (Image File Execution Options debugger) |
| `printmonitor` | Native | `bof-printmonitor` (Spooler monitor DLL registration) |

## 🏢 Active Directory Attacks (Specialized)

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `PetitPotam` | Upstream | outflanknl/C2-Tool-Collection |
| `purpleranges/bofs (regsave)` | Upstream | `purpleranges/bofs` |
| `purpleranges/bofs (groupmod)` | Upstream | `purpleranges/bofs` |
| `ndur0/bofs (dcsync)` | Native (partial) | `bof-dacledit dcsync` (replication ACEs only) |
| `SQL-BOF` | Upstream | `Tw1sm/SQL-BOF` |
| `EnumDotnet` | Native | `bof-enumdotnet` |
| `gpocheck` | Native | `bof-gpocheck` (GPO links + GPP `cpassword` decrypt) |
| `dacledit` | Native | `bof-dacledit` (DACL edit: dcsync/genericall/writeowner/remove) |
| `shadowcred` | Native | `bof-shadowcred` (`msDS-KeyCredentialLink` writer) |
| `trustdump` | Native | `bof-trustdump` (`DsEnumerateDomainTrusts`) |

## 🧰 Utility & Intel Gathering

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `KeyloggerRawInput` | Native (partial) | `bof-keylogger` (duration-limited low-level hook) |
| `Collection-BOF-Adaptix (keylogger)` | Native (partial) | `bof-keylogger` (duration-limited low-level hook) |
| `screenspy` | Native | `bof-screenspy` (repeated BMP captures) |
| `keylogger` | Native (partial) | `bof-keylogger` (duration-limited low-level hook) |
| `browserhist` | Native | `bof-browserhist` (Chrome/Edge `History` SQLite) |
| `findcreds` | Native (partial) | `bof-findcreds` (filename heuristics + built-in keywords or user regex) |
| `ScreenshotBOF` | Native | `bof-screenshot` |
| `GeoLocation_BOF` | Native (partial) | `bof-geolocation (region/timezone, not location bof-services)` |
| `msi-search` | Native | `bof-msi-search` |
| `evtxsearch-bof` | Native | `bof-evtxsearch` |
| `EnumFiles` | Native | `bof-enumfiles` |
| `ChromeHistory_bof` | Native | `bof-browserhist` |
| `EnumDrives` | Native | `bof-drives` |
| `Zip-BOF` | Upstream | `rubyattack3r/Zip-BOF` |
| `Zipper-BOF` | Upstream | `An0nUD4Y/Zipper-BOF` |
| `PortScan.c` | Native | `bof-portscan` |
| `EnumHandles` | Native | `bof-EnumHandles` (`bof-enumhandles`) |
| `ProcessListHandles` | Native | `bof-ProcessListHandles` (`bof-processhandles`) |
| `ProcessDestroy` | Upstream | trustedsec/CS-Remote-OPs-BOF |
| `selfdelete` | Native | `bof-selfdelete` (reboot/helper strategies) |
| `prefetchdel` | Native | `bof-prefetchdel` (delete `.pf` traces) |
| `threadhide` | Native | `bof-threadhide` (`ThreadHideFromDebugger`) |
| `clearmplog` | Native | `bof-clearmplog` (Defender event logs) |
| `EnumLib` | Native | `bof-listmods` |
| `proctools` | Native (partial) | `bof-proclist` |
| `cs_DriverQuery` | Native | `bof-drivers` |
| `WFPEnum` | Native | `bof-wfpenum` |

## 🔧 Adaptix-Specific / Native BOFs

| Catalog BOF | Status | This kit / upstream |
|---|---|---|
| `LDAP-Bof-Collection` | Native (partial) | `bof-ldapsearch (generic)` |
| `DCSync-Bof` | Native (partial) | `bof-dacledit dcsync` (writes replication ACEs; replication itself upstream) |
| `LSAdump-BOF` | Native (partial) | `bof-lsasecrets` (LsaRetrievePrivateData; no offline hive parsing) |
| `NBTscan-BOF` | Native | `bof-nbtscan` |
| `VaultDumpBOF` | Native | `bof-vaultdump-full` (VaultGetItem authenticators) + `bof-vaultdump` (metadata) |
| `Ada-PoisonKiller-BOF` | Upstream | `JohnRyk/...` |
| `LSAWhisperer-BOF` | Upstream | `Art-Fakt/...` |
| `AdaptixBOFs (DNS)` | Upstream | `ADHDMurky/AdaptixBOFs` |
| `Collection-BOF-Adaptix` | Upstream | `Loky-rt/Collection-BOF-Adaptix` |
| `Adaptix-inject-auto` | Native (partial) | `bof-inject` |
| `Adaptix-EDR-Recon` | Native | `bof-edrrecon` |
| `SeDebugPrivilege-BOF` | Native (partial) | `bof-tokenpriv + bof-inject` |
| `Set-Password-Auth-BOF` | Upstream | `0xGunrunner/...` |
| `add-rbcd-bof-fix` | Native | `bof-rbcd` (`msDS-AllowedToActOnBehalfOfOtherIdentity`) |
| `OSEP-ENUM` | Native (partial) | `bof-ldapsearch (generic)` |

## 🧩 Additional native BOFs (not catalog rows)

These commands extend the kit beyond the 285-row `bofs.md` catalog and are
counted in the 246 objects / 278 registered commands, not in the row summary.

| Command | Notes |
|---|---|
| `bof-installedpatches` | HotFix/CBS/Uninstall KB inventory from the registry |
| `bof-namedpipeserver` | Pipe DACLs as SDDL with permissive-ACE flags |
| `bof-envvarhunt` | Credential-ish environment variables across process PEBs (redacted by default) |
| `bof-tokenlist` | Unique process-token user/integrity/session combinations |
| `bof-icmpscan` | ICMP echo sweep of an IP, CIDR or range via `IcmpSendEcho` |
| `bof-rpcmap` | Remote endpoint-mapper dump via `RpcMgmtEpEltInq*` |
| `bof-dfscoerce` | MS-DFSNM `NetrDfsRemoveStdRoot` coercion with an embedded NDR stub |
| `bof-porthunt` | Multi-target TCP sweep from a host file |
| `bof-ptt` | Submit a KRB-CRED or AP-REQ to a logon session |
| `bof-credphish` | Native credential dialog capture (interactive session only) |
| `bof-serviceperms` | Writable service binaries/dirs and `SERVICE_CHANGE_CONFIG` rights |
| `bof-unquotedpaths` | Per-gap writable-directory check for unquoted service paths |
| `bof-tokenimpersonate` | Duplicate/impersonate a process token and optionally spawn as it |
| `bof-namedpipeimpersonate` | Wait for a pipe client and impersonate its token |
| `bof-pplkill` | Protection reporting plus non-PPL termination; refuses BYOVD |
| `bof-patchntdll` | Restore hooked syscall stubs from the clean on-disk ntdll |
| `bof-evtxpatch` | `wevtsvc.dll` detection plus a confirmed single-byte guided patch |
| `bof-bitsjob` | BITS job with `SetNotifyCmdLine`, or cancel matching jobs |
| `bof-netshpersistence` | netsh helper DLL registration under `HKLM\SOFTWARE\Microsoft\NetSh` |
| `bof-appinit` | `AppInit_DLLs` add/remove with the loader switches |
| `bof-pebwalk` | PEB image/cmdline/environment/modules for a target process |
| `bof-pipeexec` | Impersonate a pipe client and run a command with its token |
| `bof-syscallstub` | Resolve SSNs and emit or install direct syscall stubs |
| `bof-heapwalk` | Default/private heap walk plus ASCII/UTF-16 string extraction (`pid 0` = current process) |
| `bof-heapsniff` | Glob scan of heap strings for credentials, URLs and tokens, with a default pattern set |
| `bof-threadlist` | Threads with start address, state, TEB, owning module and base priority |
| `bof-vamap` | Virtual-address map with `rwx`/`image`/`mapped`/`private` filters and protection decoding |
| `bof-stacktrace` | Remote-thread stack walk through dbghelp with module and symbol naming |
| `bof-pebdump` | Alias of `bof-pebwalk`; image, command line, environment, modules and `flags` |
| `bof-lsaplugins` | LSA authentication/notification packages and lsass module inventory |
| `bof-secpackages` | SSPI security packages with capability and comment fields |
| `bof-cbtables` | User-mode hook surface: WNDPROC owner modules, `AppInit_DLLs` and hook-like modules. Does not read kernel callback chains |
| `bof-sysinfodump` | Low-level `NtQuerySystemInformation` sweep: basic, processor, performance, time, kernel modules and Win32 info |
| `bof-objectdir` | Recursive NT object-manager namespace walk with type names |
| `bof-kernelobjects` | Kernel object counts grouped by type |
| `bof-minifilterenum` | Live minifilters with altitudes and attached volumes; complements `bof-filterdrivers` |
| `bof-callbackenum` | `\Callback` object-manager entries plus callback-relevant security drivers; no kernel memory reads |
| `bof-etwenum` | ETW sessions, provider GUIDs, enable levels and flags via `QueryAllTracesW`/`EnumerateTraceGuids` |
| `bof-wdstatus` | Defender service, protection, ASR, signature age and exclusion status |
| `bof-amsilist` | AMSI providers and AMSI/AV modules in the current process |
| `bof-ppllist` | Protected processes with `PS_PROTECTION` type, audit and signer bits; complements `bof-pplkill` |
| `bof-shimdb` | Installed shim databases, custom shims and per-app layers; SDB binaries are inventoried, not parsed |
| `bof-bamdump` | BAM/DAM per-user execution history from the registry |
| `bof-amcachehunt` | Amcache.hve inventory, file hashes and timestamps; live hive or offline path |
| `bof-prefetchlist` | Prefetch parsing (v17/23/26/30/31) with MAM/XPRESS-Huffman decompression |
| `bof-syscachehive` | ShimCache/AppCompatCache parser for the live or an offline SYSTEM hive |
| `bof-wpadcheck` | Proxy/WPAD configuration plus URL resolution through `WinHttpGetProxyForUrl` |
| `bof-dnscache` | DNS client cache count, interface policy and resolver configuration |
| `bof-iptables` | WFP filters with IP/port conditions, actions and callouts; complements `bof-wfpenum` |
| `bof-wifiprofiles` | Remembered wireless profiles and authentication/cipher metadata |
| `bof-arpspoofcheck` | ARP cache and gateway poisoning indicators (duplicate MACs, gateway drift) |
| `bof-dclist` | Domain controllers and trusted-domain DC discovery over LDAP/NetAPI |
| `bof-oumap` | OU tree with GPO links, block-inheritance and enforcement state |
| `bof-aclsweep` | AD objects where a named principal holds dangerous or write rights |
| `bof-msadmcs` | `msDFSR` and `msSFU30` attributes; `msSFU30Password` is redacted |
| `bof-serviceprincipalmap` | SPNs mapped to accounts/hosts with password age |
| `bof-domainpolicycheck` | Default Domain and Default DC policy `GptTmpl.inf` parsed from SYSVOL |
| `bof-sidhist` | `sIDHistory` audit with foreign-domain and high-value RID flags |
| `bof-adminsdcheck` | `adminCount=1` DACLs compared with the AdminSDHolder template |
| `bof-detecthooks` | Compare live module exports against the on-disk image and resolve branch targets outside the module |
| `bof-consolehist` | PowerShell PSReadLine history for every profile plus Win+R RunMRU |
| `bof-installedapps` | Installed applications from the 64/32-bit Uninstall keys (no WMI) |
| `bof-shadowstack-check` | CET user-mode shadow-stack mitigation state for the current process |
| `bof-clipboard-monitor` | Bounded clipboard polling for new text over a time window |
| `bof-rdphijack` | WTS session table plus `WinStationConnectW` session hijack (SYSTEM) |
| `bof-sam-ntload` | Mount an offline hive with `NtLoadKey`, dump values, then `NtUnloadKey` |
| `bof-elevate-trusted` | Launch a process with the TrustedInstaller service token |
| `bof-stomp-pe` | Zero a loaded module's DOS/PE header to defeat header-walking scanners |
| `bof-parentless` | Spawn with a disposable parent and orphan the payload |
| `bof-startup-lnk` | Write a Startup-folder shortcut for per-user or all-users logon persistence |
| `bof-delegationcheck` | Enumerate unconstrained, constrained, protocol-transition and RBCD delegation objects |
| `bof-tokenvault` | Pagefile-backed token store that survives across BOF calls (`store/list/use/exec/drop/clear`) |

### Third-batch requests deferred or covered elsewhere

These capabilities were proposed but not compiled as new objects, either
because an existing command already covers them or because a native
single-object implementation would be unsafe or misleading:

- **Already in the kit** — `unquotedpaths`, `recentfiles`, `vssenum`,
  `smbexec`, `dcomexec`, `nbtscan-fast`/`nbtscan`, `tgtdeleg`,
  `dpapi-chrome-v20`, `sshagentkeys`, `chromecreds-abe`, `vaultdump-full`,
  `selfdelete`, `threadhide`, `handlestrip`, `wmisubscription`, `ghost-task`,
  `printmonitor`, `earlybird`, `injectthread`, `shadowcred`, `rbcd`,
  `adcs-enum`, `netsh-helper`/`netshpersistence`, `appinit-dlls`/`appinit`,
  `regpersist`/`runkey`+`ifeo`, `edr-identify`/`edrrecon` and
  `inlinewhispers2`/`syscallstub`.
- **`chisel-proxy`** — a full SOCKS/HTTP tunnel needs a long-lived relay and
  protocol state that do not fit a blocking BOF; use an external proxy.
- **`inline-assembly` / `dotnet-exec`** — CLR hosting and AMSI bypass are a
  multi-file project with known detection surface; covered upstream.
- **`ghostkatz-inline`** — an in-memory LSASS parser is large and fragile;
  `bof-procdump` plus an offline parser is the supported path.
- **`hollow` / `dll-inject` / `spawn`** — process hollowing and reflective
  loaders need a full PE loader; kept upstream rather than half-implemented.
- **`godpotato` / `scmbypass` / `trustedpath-uac` / `ppldump` /
  `silencesysmon` / `patch-edr-callbacks` / `servicemove` / `kdstab`** — each
  depends on a specific unpatched primitive or on kernel/EDR internals and is
  better tracked as its own upstream project.

### Third-batch architecture notes

- **OPSEC tier metadata** — AxScript commands expose no per-command OPSEC tier
  API in this Adaptix build, so tiers are documented in each source header
  rather than enforced in the `.axs`.
- **`src/` split** — sources intentionally remain flat in `src/`; the Makefile
  maps `src/<name>.c` to `_bin/<name>.x64.o` one-to-one.
- **Inline-syscall build pattern** — `bof-syscallstub` already resolves SSNs and
  emits or installs stubs at runtime; a compile-time inline-syscall build is
  left as a future pattern instead of a second set of objects.

### Requests covered by an existing command

Two requested capabilities were not added because an existing command already
implements them:

- **`bof-jumplistparse`** — `bof-recentfiles` already parses the
  `AutomaticDestinations`/`CustomDestinations` CFB jump lists, their `DestList`
  streams and the embedded LNK target paths.
- **`bof-netbiosnames`** — `bof-nbtscan` already sends raw UDP/137 NBSTAT
  queries and reports unique and group names. NBSTAT does not return a MAC
  address, so a separate command would only duplicate it.
