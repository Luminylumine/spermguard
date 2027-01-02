/* run.c - PermsGuard 启动器:
 *   permsguard-run.exe <目标exe> [目标参数...]
 * 读取 config/launcher-rules.ini 的黑名单前缀;命中(或黑名单为空)时:
 *   1) 以 CREATE_SUSPENDED 创建目标
 *   2) 注入 bin\permsguard_hook.dll
 *   3) 设置 PERMSGUARD_CONFIG / PERMSGUARD_SELF / PERMSGUARD_LOG 环境变量后恢复运行
 * 默认等待目标退出并返回其退出码(--no-wait 可不等待)。
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define INI_MAX 64
static char g_ruleKey[INI_MAX][128];
static char g_ruleVal[INI_MAX][1024];
static int  g_ruleN = 0;

static void load_ini(const char* path)
{
    FILE* f = fopen(path, "rb");
    if (!f) return;
    char line[1200];
    while (g_ruleN < INI_MAX && fgets(line, sizeof(line), f)) {
        char* p = line;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p || *p == '#' || *p == ';') continue;
        char* eq = strchr(p, '=');
        if (!eq) continue;
        *eq = 0;
        char* v = eq + 1;
        size_t vl = strlen(v);
        while (vl && (v[vl-1]=='\r' || v[vl-1]=='\n' || v[vl-1]==' ' || v[vl-1]=='\t')) v[--vl] = 0;
        snprintf(g_ruleKey[g_ruleN], sizeof(g_ruleKey[0]), "%s", p);
        snprintf(g_ruleVal[g_ruleN], sizeof(g_ruleVal[0]), "%s", v);
        g_ruleN++;
    }
    fclose(f);
}

static const char* ini_get(const char* key, const char* def)
{
    for (int i = 0; i < g_ruleN; i++)
        if (!_stricmp(g_ruleKey[i], key)) return g_ruleVal[i];
    return def;
}

static void dir_of(const char* path, char* out, size_t outn)
{
    snprintf(out, outn, "%s", path);
    char* s = strrchr(out, '\\');
    char* s2 = strrchr(out, '/');
    char* last = (s > s2) ? s : s2;
    if (last) *last = 0; else snprintf(out, outn, ".");
}

static BOOL inject_dll(HANDLE hProcess, const wchar_t* dllPath)
{
    SIZE_T bytes = (wcslen(dllPath) + 1) * sizeof(WCHAR);
    LPVOID remote = VirtualAllocEx(hProcess, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) return FALSE;
    if (!WriteProcessMemory(hProcess, remote, dllPath, bytes, NULL)) return FALSE;
    FARPROC ll = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    HANDLE t = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)ll, remote, 0, NULL);
    if (!t) return FALSE;
    WaitForSingleObject(t, 10000);
    DWORD code = 0;
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    return code != 0;
}

static BOOL startswith_ci(const char* s, const char* prefix)
{
    size_t n = strlen(prefix);
    return n && _strnicmp(s, prefix, n) == 0;
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: permsguard-run.exe <target.exe> [args...] [--no-wait]\n");
        return 1;
    }
    int noWait = 0, force_run = 0;
    char target[MAX_PATH];
    snprintf(target, sizeof(target), "%s", argv[1]);
    for (int i = 2; i < argc; i++) {
        if (!_stricmp(argv[i], "--no-wait")) noWait = 1;
        if (!_stricmp(argv[i], "--force-run")) force_run = 1;
    }

    char exeDir[MAX_PATH], cfgDir[MAX_PATH], binDir[MAX_PATH];
    char selfPath[MAX_PATH];
    GetModuleFileNameA(NULL, selfPath, MAX_PATH);
    dir_of(selfPath, exeDir, sizeof(exeDir));
    snprintf(binDir, sizeof(binDir), "%s", exeDir);
    snprintf(cfgDir, sizeof(cfgDir), "%s\\..\\config", exeDir);

    char rulesPath[MAX_PATH], iniPath[MAX_PATH], dllPathA[MAX_PATH];
    snprintf(rulesPath, sizeof(rulesPath), "%s\\launcher-rules.ini", cfgDir);
    snprintf(iniPath,  sizeof(iniPath),  "%s\\hook-values.ini",  cfgDir);
    snprintf(dllPathA, sizeof(dllPathA), "%s\\permsguard_hook.dll", binDir);
    load_ini(rulesPath);

    /* 决定是否注入:黑名单为空→注入(便于测试);否则前缀匹配 */
    int inject = 0;
    int rules = 0;
    for (int i = 0; i < g_ruleN; i++)
        if (!_strnicmp(g_ruleKey[i], "blacklist_", 10)) rules++;
    if (rules == 0) inject = 1;
    else {
        char fullTarget[MAX_PATH];
        if (GetFullPathNameA(target, MAX_PATH, fullTarget, NULL)) {
            for (int i = 0; i < g_ruleN; i++)
                if (!_strnicmp(g_ruleKey[i], "blacklist_", 10) && startswith_ci(fullTarget, g_ruleVal[i])) { inject = 1; break; }
        }
    }

    /* 目标是否存在 */
    DWORD attr = GetFileAttributesA(target);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "target not found: %s\n", target);
        return 2;
    }

    wchar_t wDll[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, dllPathA, -1, wDll, MAX_PATH);

    /* 组命令行(带引号) */
    char cmdline[32768];
    snprintf(cmdline, sizeof(cmdline), "\"%s\"", target);
    for (int i = 2; i < argc; i++) {
        if (!_stricmp(argv[i], "--no-wait")) continue;
        if (!_stricmp(argv[i], "--force-run")) continue;
        strncat(cmdline, " ", sizeof(cmdline) - strlen(cmdline) - 1);
        strncat(cmdline, argv[i], sizeof(cmdline) - strlen(cmdline) - 1);
    }

    if (!inject) {
        /* 不在黑名单内:直接启动,不接管 */
        STARTUPINFOA si; PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
        ZeroMemory(&pi, sizeof(pi));
        if (!CreateProcessA(target, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            fprintf(stderr, "CreateProcess failed: %lu\n", GetLastError());
            return 3;
        }
        printf("[permsguard] not in blacklist, launched plain: pid=%lu\n", (unsigned long)pi.dwProcessId);
        CloseHandle(pi.hThread);
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD code = 0; GetExitCodeThread(pi.hProcess, &code);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
        return (int)code;
    }

    /* 设置 hook 环境变量(子进程继承) */
    char iniNorm[MAX_PATH], dllNorm[MAX_PATH];
    GetFullPathNameA(iniPath, MAX_PATH, iniNorm, NULL);
    GetFullPathNameA(dllPathA, MAX_PATH, dllNorm, NULL);
    SetEnvironmentVariableA("PERMSGUARD_CONFIG", iniNorm);
    SetEnvironmentVariableA("PERMSGUARD_SELF", dllNorm);
    SetEnvironmentVariableA("PERMSGUARD_LOG", ini_get("log_udp", "127.0.0.1:27891"));

    STARTUPINFOA si; PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    ZeroMemory(&pi, sizeof(pi));
    if (!CreateProcessA(target, cmdline, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "CreateProcess failed: %lu\n", GetLastError());
        return 3;
    }
    BOOL ok = inject_dll(pi.hProcess, wDll);
    if (!ok) {
        /* GPT 审查修复:注入失败默认终止目标,避免"进程在跑但无保护"的错觉;
         * 明确要求裸跑时加 --force-run */
        if (force_run) {
            fprintf(stderr, "[permsguard] WARN: injection failed, running WITHOUT spoofing (--force-run)\n");
        } else {
            fprintf(stderr, "[permsguard] ERROR: injection failed; target terminated (use --force-run to run unprotected)\n");
            TerminateProcess(pi.hProcess, 4);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            return 4;
        }
    } else {
        printf("[permsguard] injected into pid=%lu (%s)\n", (unsigned long)pi.dwProcessId, target);
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    if (noWait) { CloseHandle(pi.hProcess); return ok ? 0 : 4; }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    return (int)code;
}
