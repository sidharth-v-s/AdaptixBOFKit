/*
 * ai-surface - map installed AI/Copilot tooling and the local locations
 * where those tools keep configuration, cache or credential material.
 *
 * This is presence/metadata only.  Environment variables are reported as
 * set or not set, never with their values, and no credential file is read.
 */
#include "beacon.h"
#include "bofdefs.h"
#include "helpers.h"
#include "reghelp.h"

#define AI_PATH_MAX 1024

static void expand_path(const char *raw, char *out, int outsz)
{
    DWORD n;
    out[0] = 0;
    if (!raw) return;
    n = KERNEL32$ExpandEnvironmentStringsA(raw, out, (DWORD)outsz);
    if (n == 0 || n > (DWORD)outsz) {
        bof_strncpy(out, raw, outsz);
    }
}

static void check_path(const char *label, const char *raw)
{
    char path[AI_PATH_MAX];
    DWORD attr;

    expand_path(raw, path, sizeof(path));
    attr = KERNEL32$GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        BeaconPrintf(CALLBACK_OUTPUT, "  [ ] %-32s %s\n", label, path);
    } else {
        const char *kind = (attr & FILE_ATTRIBUTE_DIRECTORY) ? "dir" : "file";
        BeaconPrintf(CALLBACK_OUTPUT, "  [+] %-32s %s (%s)\n",
                     label, path, kind);
    }
}

static void check_env(const char *name)
{
    DWORD n = KERNEL32$GetEnvironmentVariableA(name, NULL, 0);
    if (n > 0) {
        BeaconPrintf(CALLBACK_OUTPUT, "  [+] env %-28s set\n", name);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "  [ ] env %-28s not set\n", name);
    }
}

/* List up to max matching entries in an environment-expanded directory. */
static void scan_dir(const char *raw_dir, const char *pattern,
                     const char *label, int max)
{
    char dir[AI_PATH_MAX], glob[AI_PATH_MAX];
    WIN32_FIND_DATAA fd;
    HANDLE h;
    int shown = 0;

    expand_path(raw_dir, dir, sizeof(dir));
    bof_snprintf(glob, sizeof(glob), "%s\\%s", dir, pattern);
    h = KERNEL32$FindFirstFileA(glob, &fd);
    if (h == INVALID_HANDLE_VALUE) return;

    do {
        if (fd.cFileName[0] == '.') continue;
        if (shown == 0) {
            BeaconPrintf(CALLBACK_OUTPUT, "  [+] %-32s\n", label);
        }
        BeaconPrintf(CALLBACK_OUTPUT, "        %s\n", fd.cFileName);
        shown++;
    } while (shown < max && KERNEL32$FindNextFileA(h, &fd));

    KERNEL32$FindClose(h);
}

static void show_copilot_policy(void)
{
    DWORD v;
    int rc;

    rc = bof_reg_dword(HKEY_CURRENT_USER,
                       "Software\\Policies\\Microsoft\\Windows\\WindowsCopilot",
                       "TurnOffWindowsCopilot", &v);
    if (rc == 0) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [!] Windows Copilot user policy: %s\n",
                     v ? "disabled (TurnOffWindowsCopilot=1)"
                       : "enabled (TurnOffWindowsCopilot=0)");
    } else {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [ ] Windows Copilot user policy: not configured\n");
    }

    rc = bof_reg_dword(HKEY_LOCAL_MACHINE,
                       "SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsCopilot",
                       "TurnOffWindowsCopilot", &v);
    if (rc == 0) {
        BeaconPrintf(CALLBACK_OUTPUT,
                     "  [!] Windows Copilot machine policy: %s\n",
                     v ? "disabled (TurnOffWindowsCopilot=1)"
                       : "enabled (TurnOffWindowsCopilot=0)");
    }
}

void go(char *args, int alen)
{
    (void)args; (void)alen;

    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] AI / Copilot surface for the current user\n");
    BeaconPrintf(CALLBACK_OUTPUT,
                 "[*] Presence only; environment values and file contents are "
                 "not read.\n");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[Windows Copilot]\n");
    show_copilot_policy();
    scan_dir("%LOCALAPPDATA%\\Packages", "Microsoft.Copilot_*",
             "Copilot app packages", 8);
    scan_dir("%LOCALAPPDATA%\\Packages", "Microsoft.Windows.Ai.Copilot*",
             "Copilot provider packages", 8);
    scan_dir("%ProgramFiles%\\WindowsApps", "Microsoft.Copilot_*",
             "WindowsApps Copilot", 8);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[Microsoft Edge / Copilot]\n");
    check_path("Edge user data", "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data");
    check_path("Edge Local State (key store)",
               "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Local State");
    check_path("Edge default profile",
               "%LOCALAPPDATA%\\Microsoft\\Edge\\User Data\\Default\\Preferences");
    scan_dir("%LOCALAPPDATA%\\Microsoft\\Edge\\User Data",
             "Profile *", "Edge profiles", 8);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[GitHub Copilot / VS Code]\n");
    check_path("VS Code global storage",
               "%APPDATA%\\Code\\User\\globalStorage\\state.vscdb");
    check_path("VS Code Insiders storage",
               "%APPDATA%\\Code - Insiders\\User\\globalStorage\\state.vscdb");
    check_path("VS Code settings",
               "%APPDATA%\\Code\\User\\settings.json");
    check_path("GitHub CLI hosts file",
               "%APPDATA%\\GitHub CLI\\hosts.yml");
    scan_dir("%USERPROFILE%\\.vscode\\extensions",
             "github.copilot*", "GitHub Copilot extensions", 8);
    scan_dir("%USERPROFILE%\\.vscode-insiders\\extensions",
             "github.copilot*", "GitHub Copilot (Insiders)", 8);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[ChatGPT desktop]\n");
    check_path("ChatGPT program", "%LOCALAPPDATA%\\Programs\\ChatGPT");
    check_path("ChatGPT roaming profile", "%APPDATA%\\ChatGPT");
    scan_dir("%LOCALAPPDATA%\\Packages", "OpenAI.ChatGPT*",
             "ChatGPT app packages", 8);
    scan_dir("%LOCALAPPDATA%\\Packages", "*ChatGPT*",
             "ChatGPT-like app packages", 8);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[Claude desktop]\n");
    check_path("Claude program", "%LOCALAPPDATA%\\AnthropicClaude");
    check_path("Claude roaming profile", "%APPDATA%\\Claude");
    check_path("Claude config", "%APPDATA%\\Claude\\claude_desktop_config.json");
    scan_dir("%LOCALAPPDATA%\\Packages", "*Claude*",
             "Claude app packages", 8);

    BeaconPrintf(CALLBACK_OUTPUT, "\n[Cursor / local model tooling]\n");
    check_path("Cursor program", "%LOCALAPPDATA%\\Programs\\cursor");
    check_path("Cursor global storage",
               "%APPDATA%\\Cursor\\User\\globalStorage\\state.vscdb");
    scan_dir("%LOCALAPPDATA%\\Programs", "*cursor*", "Cursor installs", 8);
    check_path("Ollama data", "%USERPROFILE%\\.ollama");
    check_path("Ollama private key", "%USERPROFILE%\\.ollama\\id_ed25519");
    check_path("Ollama models", "%USERPROFILE%\\.ollama\\models");
    check_path("LM Studio data", "%USERPROFILE%\\.lmstudio");
    check_path("Hugging Face cache", "%USERPROFILE%\\.cache\\huggingface");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[AI credential / token locations]\n");
    check_path("VS Code state DB",
               "%APPDATA%\\Code\\User\\globalStorage\\state.vscdb");
    check_path("Cursor state DB",
               "%APPDATA%\\Cursor\\User\\globalStorage\\state.vscdb");
    check_path("Azure CLI token cache",
               "%USERPROFILE%\\.azure\\accessTokens.json");
    check_path("Azure CLI MSAL cache",
               "%USERPROFILE%\\.azure\\msal_token_cache.json");
    check_path("Azure CLI profile",
               "%USERPROFILE%\\.azure\\azureProfile.json");
    check_path("AWS shared credentials",
               "%USERPROFILE%\\.aws\\credentials");
    check_path("gcloud credentials DB",
               "%APPDATA%\\gcloud\\credentials.db");
    check_path("Hugging Face token",
               "%USERPROFILE%\\.cache\\huggingface\\token");

    BeaconPrintf(CALLBACK_OUTPUT, "\n[AI-related environment variables]\n");
    check_env("OPENAI_API_KEY");
    check_env("AZURE_OPENAI_API_KEY");
    check_env("ANTHROPIC_API_KEY");
    check_env("GOOGLE_API_KEY");
    check_env("GEMINI_API_KEY");
    check_env("HUGGINGFACE_TOKEN");
    check_env("HF_TOKEN");
    check_env("GITHUB_TOKEN");
    check_env("GH_TOKEN");
    check_env("COHERE_API_KEY");
    check_env("MISTRAL_API_KEY");

    BeaconPrintf(CALLBACK_OUTPUT,
                 "\n[*] Note: broker/DPAPI-protected secrets under the listed "
                 "paths are not decrypted by this command.\n");
}
