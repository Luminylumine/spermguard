/* ============================================================================
 * hook.c - PermsGuard 伪装 Hook DLL (M2, v0.2)
 * ----------------------------------------------------------------------------
 * 注入到目标进程后,对"读取系统/个人信息"的 Win32 通道做 IAT 级拦截,
 * 默认动作 = 喂伪装值(统一伪装档案,见 config/hook-values.ini),而非拒绝。
 *
 * 覆盖(按 umber-finch / wcprobe 最小集合扩充):
 *   身份:   GetUserNameW/A, GetUserNameExW/A, GetComputerNameW/A,
 *           GetComputerNameExW/A, gethostname, 环境变量(USERNAME 等)
 *   区域:   GetUserDefaultLocaleName/System, LangID×4, LCID×2, GetUserGeoID,
 *           GetLocaleInfoW/A(重定向 en-US), 时区三 API
 *   硬件:   GetSystemInfo/GetNativeSystemInfo(核心数), GlobalMemoryStatusEx,
 *           GetPhysicallyInstalledSystemMemory, GetSystemPowerStatus,
 *           EnumDisplayDevicesW(显卡名→Intel / 显示器→通用), 固件表→0
 *   注册表: MachineGuid/ProductId/InstallDate/SQM/CPU 串/时区/机器名/
 *           系统代理(ProxyEnable 等) —— 句柄路径追踪后按值改写
 *   网络:   GetExtendedTcpTable/UdpTable(→空表), GetAdaptersAddresses(MAC→假)
 *   用户操作: SetWindowsHookExW(→NULL), GetAsyncKeyState/GetKeyState/
 *           GetKeyboardState(→0), GetClipboardData(→NULL),
 *           GetForegroundWindow/GetWindowTextW(→NULL/空), GetLastInputInfo,
 *           GetSystemMetrics(SM_REMOTESESSION→0), 开机时长 GetTickCount64(→假)
 *   断路:   CoCreateInstance/Ex(CLSID_WbemLocator) → 拒绝(WMI 断路)
 *   反探测: 自身模块从 Module32First/Next、EnumProcessModules 中隐藏
 *   传播:   CreateProcessW/A 自动挂起→注入→恢复(子进程同样被接管)
 *
 * 构建(MinGW x64):
 *   gcc -shared -O2 -static-libgcc -o permsguard_hook.dll hook.c -lws2_32 -liphlpapi
 * ============================================================================ */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include <stdlib.h>

/* ------------------------------------------------------------------ */
/* 配置(hook-values.ini,key=value,UTF-8)                              */
/* ------------------------------------------------------------------ */
#define CFG_MAX 96
static struct { wchar_t key[80]; wchar_t val[256]; } g_cfg[CFG_MAX];
static int g_cfgN = 0;

static HMODULE g_self = NULL;
static wchar_t g_selfPathW[MAX_PATH] = {0};
static char    g_exeNameA[128] = "unknown";
static ULONGLONG g_initTick = 0;

static wchar_t g_userProfile[256] = L"C:\\Users\\Alex";
static wchar_t g_homePath[256]    = L"\\Users\\Alex";
static wchar_t g_logonServer[256] = L"\\\\HUAWEI-PC";
static wchar_t g_cpuIdent[256]    = L"Unknown";
static wchar_t g_coresStr[32]     = L"16";
static wchar_t g_fakeGuid2[128]   = L"{11111111-2222-3333-4444-555555555555}";

static void lower_w(wchar_t* s){ for (; *s; ++s) if (*s >= L'A' && *s <= L'Z') *s += 32; }

static const wchar_t* stristr_w(const wchar_t* hay, const wchar_t* needle)
{
    if (!hay || !needle) return NULL;
    size_t nl = wcslen(needle);
    if (!nl) return hay;
    for (const wchar_t* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nl && p[i]) {
            wchar_t a = p[i], b = needle[i];
            if (a >= L'A' && a <= L'Z') a += 32;
            if (b >= L'A' && b <= L'Z') b += 32;
            if (a != b) break;
            ++i;
        }
        if (i == nl) return p;
    }
    return NULL;
}

static BOOL ends_with_w(const wchar_t* s, const wchar_t* suf)
{
    size_t a = wcslen(s), b = wcslen(suf);
    if (a < b) return FALSE;
    return _wcsicmp(s + (a - b), suf) == 0;
}

/* debug 日志路径:<dll目录>\..\logs\hook-debug.log(运行时推导,不硬编码本机路径) */
static void debug_log_path(char* out, size_t cap)
{
    wchar_t dir[MAX_PATH];
    wcsncpy(dir, g_selfPathW, MAX_PATH - 1); dir[MAX_PATH - 1] = 0;
    wchar_t* s = wcsrchr(dir, L'\\');
    if (s) *s = 0;
    wchar_t wlog[MAX_PATH];
    _snwprintf(wlog, MAX_PATH, L"%s\\..\\logs\\hook-debug.log", dir);
    wlog[MAX_PATH - 1] = 0;
    WideCharToMultiByte(CP_UTF8, 0, wlog, -1, out, (int)cap, NULL, NULL);
}
static void cfg_load(const char* path)
{
    FILE* f = fopen(path, "rb");
    if (!f) return;
    char line[700];
    while (g_cfgN < CFG_MAX && fgets(line, sizeof(line), f)) {
        char* p = line;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (!*p || *p == '#' || *p == ';') continue;
        char* eq = strchr(p, '=');
        if (!eq) continue;
        *eq = 0;
        char* v = eq + 1;
        size_t vl = strlen(v);
        while (vl && (v[vl-1]=='\r' || v[vl-1]=='\n' || v[vl-1]==' ' || v[vl-1]=='\t')) v[--vl] = 0;
        char* k = p;
        size_t kl = strlen(k);
        while (kl && (k[kl-1]==' ' || k[kl-1]=='\t')) k[--kl] = 0;
        MultiByteToWideChar(CP_UTF8, 0, k, -1, g_cfg[g_cfgN].key, 80);
        g_cfg[g_cfgN].key[79] = 0;
        MultiByteToWideChar(CP_UTF8, 0, v, -1, g_cfg[g_cfgN].val, 256);
        g_cfgN++;
    }
    fclose(f);
}

static const wchar_t* CFGW(const wchar_t* key, const wchar_t* def)
{
    for (int i = 0; i < g_cfgN; ++i)
        if (!_wcsicmp(g_cfg[i].key, key)) return g_cfg[i].val;
    return def;
}
static int CFGI(const wchar_t* key, int def)
{
    for (int i = 0; i < g_cfgN; ++i)
        if (!_wcsicmp(g_cfg[i].key, key)) return _wtoi(g_cfg[i].val);
    return def;
}
/* ---------- D 轮:每应用档案(锚点 + 传播标记 + 类别覆盖) ---------- */
/* config\perapp.ini 每行:`锚点|key=val`(锚点为全路径或 exe 文件名)。
 * 单调性:key 白名单 = flags.*(伪装参数),值类(假用户名等)不可覆盖 —— 树内同一台假机器。 */
typedef struct { wchar_t anchor[260]; wchar_t key[80]; wchar_t val[16]; } PAENT;
static PAENT g_pa[64];
static int g_paN = 0;
static int g_appIdx = -1;          /* 命中的第一条条目下标;-1=默认档案 */
static wchar_t g_appAnchor[260] = {0};

static void perapp_load(const char* path)
{
    FILE* f = fopen(path, "rb");
    if (!f) return;
    char line[700];
    while (g_paN < 64 && fgets(line, sizeof(line), f)) {
        char* q = line;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') ++q;
        if (!*q || *q == '#' || *q == ';') continue;
        char* bar = strchr(q, '|');
        if (!bar) continue;
        *bar = 0;
        char* kv = bar + 1;
        char* eq = strchr(kv, '=');
        if (!eq) continue;
        *eq = 0;
        char* k = kv;
        size_t kl = strlen(k);
        while (kl && (k[kl-1]=='\r' || k[kl-1]=='\n' || k[kl-1]==' ' || k[kl-1]=='\t')) k[--kl] = 0;
        char* a = q;
        size_t al = strlen(a);
        while (al && (a[al-1]=='\r' || a[al-1]=='\n' || a[al-1]==' ' || a[al-1]=='\t')) a[--al] = 0;
        char* v = eq + 1;
        size_t vl = strlen(v);
        while (vl && (v[vl-1]=='\r' || v[vl-1]=='\n' || v[vl-1]==' ' || v[vl-1]=='\t')) v[--vl] = 0;
        /* 单调性白名单:仅 flags.* 与 debug.mask(兼容性覆盖)可改 */
        if (strncmp(k, "flags.", 6) != 0 && strcmp(k, "debug.mask") != 0) continue;
        PAENT* e = &g_pa[g_paN];
        MultiByteToWideChar(CP_UTF8, 0, a, -1, e->anchor, 260); e->anchor[259] = 0;
        MultiByteToWideChar(CP_UTF8, 0, k, -1, e->key, 80);     e->key[79] = 0;
        MultiByteToWideChar(CP_UTF8, 0, v, -1, e->val, 16);     e->val[15] = 0;
        g_paN++;
    }
    fclose(f);
}

static int pa_anchor_match(const wchar_t* anchor, const wchar_t* full, const wchar_t* name)
{
    if (wcschr(anchor, L'\\') || wcschr(anchor, L'/')) return _wcsicmp(anchor, full) == 0;
    return _wcsicmp(anchor, name) == 0;
}

/* 归属:1) PG_PROFILE 传播标记(锚点字符串,父 hook 写) 2) exe 锚点兜底 3) 默认 */
static void perapp_assign(void)
{
    wchar_t mark[260] = {0};
    GetEnvironmentVariableW(L"PG_PROFILE", mark, 260);
    if (mark[0]) {
        for (int i = 0; i < g_paN; ++i)
            if (_wcsicmp(g_pa[i].anchor, mark) == 0) { g_appIdx = i; wcscpy(g_appAnchor, g_pa[i].anchor); return; }
    }
    wchar_t full[MAX_PATH] = {0};
    GetModuleFileNameW(NULL, full, MAX_PATH);
    const wchar_t* nm = wcsrchr(full, L'\\');
    nm = nm ? nm + 1 : full;
    for (int i = 0; i < g_paN; ++i)
        if (pa_anchor_match(g_pa[i].anchor, full, nm)) { g_appIdx = i; wcscpy(g_appAnchor, g_pa[i].anchor); return; }
}

static int app_flag(const wchar_t* key, int def)
{
    if (g_appIdx >= 0 && g_paN) {
        const wchar_t* anchor = g_pa[g_appIdx].anchor;
        for (int i = 0; i < g_paN; ++i)
            if (wcscmp(g_pa[i].anchor, anchor) == 0 && !_wcsicmp(g_pa[i].key, key))
                return _wtoi(g_pa[i].val);
    }
    return CFGI(key, def);
}

static int spoof_identity(void)   { return app_flag(L"flags.spoof_identity", 1); }
static int spoof_locale(void)     { return app_flag(L"flags.spoof_locale", 1); }
static int spoof_hardware(void)   { return app_flag(L"flags.spoof_hardware", 1); }
static int spoof_reg(void)        { return app_flag(L"flags.spoof_registry", 1); }
static int spoof_nettable(void)   { return app_flag(L"flags.spoof_networktables", 1); }
static int spoof_userops(void)    { return app_flag(L"flags.spoof_userops", 1); }
static int spoof_wmi(void)        { return app_flag(L"flags.spoof_wmi", 1); }
static int spoof_firmware(void)   { return CFGI(L"flags.spoof_firmware", 1); }
static int spoof_processes(void)  { return app_flag(L"flags.spoof_processes", 1); }
static int inject_children(void)  { return CFGI(L"flags.inject_children", 1); }
static int hide_module(void)      { return CFGI(L"flags.hide_module", 1); }

/* IAT 引擎前置声明(stub 区会用到) */
static void patch_iat_for_module(HMODULE base);
static void patch_iat_for_module_f(HMODULE base, const wchar_t* nameFilter);
static void patch_all_modules(void);

/* ------------------------------------------------------------------ */
/* UDP 审计(尽力而为,不阻塞)                                         */
/* ------------------------------------------------------------------ */
static SOCKET g_udp = INVALID_SOCKET;
static SOCKADDR_IN g_udpAddr;
static volatile LONG g_inDllMain = 0;  /* Loader Lock 内丢弃审计(避免锁内 WSAStartup) */
static int g_udpReady = 0;      /* 0=未尝试 1=OK -1=失败 */
static LONG g_udpTried = 0;

static void log_hit(const char* cat, const char* api)
{
    if (g_inDllMain) return;   /* DllMain 内不做网络初始化(B 项修复) */
    if (g_udpReady == 0) {
        if (InterlockedCompareExchange(&g_udpTried, 1, 0) == 0) {
            WSADATA w;
            g_udpReady = (WSAStartup(0x0202, &w) == 0) ? 1 : -1;
        }
    }
    if (g_udpReady != 1) return;
    if (g_udp == INVALID_SOCKET) {
        const char* ep = getenv("PERMSGUARD_LOG");
        if (!ep) return;
        char ip[64] = {0};
        const char* colon = strrchr(ep, ':');
        if (!colon) return;
        size_t il = (size_t)(colon - ep);
        if (il == 0 || il >= sizeof(ip)) return;
        memcpy(ip, ep, il);
        int port = atoi(colon + 1);
        if (port <= 0) return;
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s == INVALID_SOCKET) return;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        memset(&g_udpAddr, 0, sizeof(g_udpAddr));
        g_udpAddr.sin_family = AF_INET;
        g_udpAddr.sin_port = htons((u_short)port);
        g_udpAddr.sin_addr.s_addr = inet_addr(ip);
        if (g_udpAddr.sin_addr.s_addr == INADDR_NONE) { closesocket(s); return; }
        g_udp = s;
    }
    /* 限流:同一 (cat|api) 每秒最多 16 条,超出丢弃 */
    {
        static struct { char key[80]; DWORD sec; DWORD cnt; } rl[64];
        static CRITICAL_SECTION rlLock;
        static int rlInit = 0;
        if (!rlInit) { InitializeCriticalSection(&rlLock); rlInit = 1; }
        char key[80];
        _snprintf(key, sizeof(key) - 1, "%s|%s", cat, api);
        key[sizeof(key) - 1] = 0;
        DWORD tick = GetTickCount();
        EnterCriticalSection(&rlLock);
        int blk = 0;
        int slot = -1, empt = -1;
        for (int i = 0; i < 64; ++i) {
            if (!rl[i].key[0]) { if (empt < 0) empt = i; continue; }
            if (!strcmp(rl[i].key, key)) { slot = i; break; }
        }
        if (slot < 0) slot = empt;
        if (slot >= 0) {
            if (slot >= 0 && (strcmp(rl[slot].key, key) != 0 || tick - rl[slot].sec >= 1000)) {
                lstrcpynA(rl[slot].key, key, 79); rl[slot].sec = tick; rl[slot].cnt = 0;
            }
            if (++rl[slot].cnt > 16) blk = 1;
        }
        LeaveCriticalSection(&rlLock);
        if (blk) return;
    }
    char buf[1024];
    int n = snprintf(buf, sizeof(buf), "PG|%lu|%s|%s|%s",
                     (unsigned long)GetCurrentProcessId(), g_exeNameA, api, cat);
    if (n > 0) sendto(g_udp, buf, n, 0, (SOCKADDR*)&g_udpAddr, sizeof(g_udpAddr));
}

/* ------------------------------------------------------------------ */
/* 原函数指针                                                          */
/* ------------------------------------------------------------------ */
#define ORIG(ret, name, args) typedef ret (WINAPI *pfn_##name) args; static pfn_##name O_##name = NULL;

ORIG(BOOL,    GetUserNameW, (LPWSTR, LPDWORD))
ORIG(BOOL,    GetUserNameA, (LPSTR, LPDWORD))
ORIG(BOOLEAN, GetUserNameExW, (int, LPWSTR, PULONG))
ORIG(BOOLEAN, GetUserNameExA, (int, LPSTR, PULONG))
ORIG(BOOL,    GetComputerNameW, (LPWSTR, LPDWORD))
ORIG(BOOL,    GetComputerNameA, (LPSTR, LPDWORD))
ORIG(BOOL,    GetComputerNameExW, (int, LPWSTR, LPDWORD))
ORIG(BOOL,    GetComputerNameExA, (int, LPSTR, LPDWORD))
ORIG(int,     gethostname, (char*, int))
ORIG(int,     GetLocaleInfoW, (LCID, LCTYPE, LPWSTR, int))
ORIG(int,     GetLocaleInfoA, (LCID, LCTYPE, LPSTR, int))
ORIG(LCID,    GetUserDefaultLCID, (void))
ORIG(LCID,    GetSystemDefaultLCID, (void))
ORIG(LANGID,  GetUserDefaultLangID, (void))
ORIG(LANGID,  GetSystemDefaultLangID, (void))
ORIG(LANGID,  GetUserDefaultUILanguage, (void))
ORIG(LANGID,  GetSystemDefaultUILanguage, (void))
ORIG(int,     GetUserDefaultLocaleName, (LPWSTR, int))
ORIG(int,     GetSystemDefaultLocaleName, (LPWSTR, int))
ORIG(DWORD,   GetUserGeoID, (DWORD))
ORIG(DWORD,   GetTimeZoneInformation, (LPTIME_ZONE_INFORMATION))
ORIG(DWORD,   GetDynamicTimeZoneInformation, (void*))
ORIG(BOOL,    GetTimeZoneInformationForYear, (WORD, void*, LPTIME_ZONE_INFORMATION))
ORIG(void,    GetSystemInfo, (LPSYSTEM_INFO))
ORIG(void,    GetNativeSystemInfo, (LPSYSTEM_INFO))
ORIG(BOOL,    GlobalMemoryStatusEx, (LPMEMORYSTATUSEX))
ORIG(BOOL,    GetPhysicallyInstalledSystemMemory, (PULONGLONG))
ORIG(BOOL,    GetSystemPowerStatus, (LPSYSTEM_POWER_STATUS))
ORIG(DWORD,   GetEnvironmentVariableW, (LPCWSTR, LPWSTR, DWORD))
ORIG(DWORD,   GetEnvironmentVariableA, (LPCSTR, LPSTR, DWORD))
ORIG(BOOL,    Process32FirstW, (HANDLE, LPPROCESSENTRY32W))
ORIG(BOOL,    Process32NextW, (HANDLE, LPPROCESSENTRY32W))
ORIG(BOOL,    Process32First, (HANDLE, LPPROCESSENTRY32))
ORIG(BOOL,    Process32Next, (HANDLE, LPPROCESSENTRY32))
ORIG(DWORD,   WlanEnumInterfaces, (HANDLE, void*, void*))
ORIG(DWORD,   WlanGetAvailableNetworkList, (HANDLE, const void*, DWORD, void*, void*))
ORIG(DWORD,   WlanGetNetworkBssList, (HANDLE, const void*, const void*, int, DWORD, int, void*, void*))
ORIG(LSTATUS, RegEnumKeyExW, (HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPWSTR, LPDWORD, PFILETIME))
ORIG(LSTATUS, RegEnumKeyExA, (HKEY, DWORD, LPSTR, LPDWORD, LPDWORD, LPSTR, LPDWORD, PFILETIME))
ORIG(LSTATUS, RegEnumKeyW, (HKEY, DWORD, LPWSTR, LPDWORD))
ORIG(LSTATUS, RegEnumKeyA, (HKEY, DWORD, LPSTR, LPDWORD))
ORIG(LSTATUS, RegEnumValueW, (HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD))
ORIG(LSTATUS, RegEnumValueA, (HKEY, DWORD, LPSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD))
ORIG(int,     getaddrinfo, (const char*, const char*, void*, void*))
ORIG(int,     GetAddrInfoW, (const wchar_t*, const wchar_t*, void*, void*))
ORIG(DWORD,   NetWkstaGetInfo, (wchar_t*, int, BYTE**))
ORIG(LPWSTR,  GetEnvironmentStringsW, (void))
ORIG(LSTATUS, RegOpenKeyExW, (HKEY, LPCWSTR, DWORD, REGSAM, PHKEY))
ORIG(LSTATUS, RegOpenKeyExA, (HKEY, LPCSTR, DWORD, REGSAM, PHKEY))
ORIG(LSTATUS, RegCreateKeyExW, (HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD))
ORIG(LSTATUS, RegCreateKeyExA, (HKEY, LPCSTR, DWORD, LPSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD))
ORIG(LSTATUS, RegQueryValueExW, (HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD))
ORIG(LSTATUS, RegQueryValueExA, (HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD))
ORIG(LSTATUS, RegGetValueW, (HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD))
ORIG(LSTATUS, RegGetValueA, (HKEY, LPCSTR, LPCSTR, DWORD, LPDWORD, PVOID, LPDWORD))
ORIG(LSTATUS, RegCloseKey, (HKEY))
ORIG(DWORD,   GetExtendedTcpTable, (PVOID, PDWORD, BOOL, ULONG, int, ULONG))
ORIG(DWORD,   GetExtendedUdpTable, (PVOID, PDWORD, BOOL, ULONG, int, ULONG))
ORIG(ULONG,   GetAdaptersAddresses, (ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG))
ORIG(HHOOK,   SetWindowsHookExW, (int, HOOKPROC, HINSTANCE, DWORD))
ORIG(HHOOK,   SetWindowsHookExA, (int, HOOKPROC, HINSTANCE, DWORD))
ORIG(SHORT,   GetAsyncKeyState, (int))
ORIG(SHORT,   GetKeyState, (int))
ORIG(BOOL,    GetKeyboardState, (PBYTE))
ORIG(HANDLE,  GetClipboardData, (UINT))
ORIG(HWND,    GetForegroundWindow, (void))
ORIG(int,     GetWindowTextW, (HWND, LPWSTR, int))
ORIG(int,     GetSystemMetrics, (int))
ORIG(BOOL,    GetLastInputInfo, (void*))
ORIG(ULONGLONG, GetTickCount64, (void))
ORIG(BOOL,    EnumDisplayDevicesW, (LPCWSTR, DWORD, PDISPLAY_DEVICEW, DWORD))
ORIG(UINT,    GetSystemFirmwareTable, (DWORD, DWORD, PVOID, DWORD))
ORIG(HRESULT, CoCreateInstance, (REFCLSID, LPUNKNOWN, DWORD, REFIID, PVOID*))
ORIG(HRESULT, CoCreateInstanceEx, (REFCLSID, LPUNKNOWN, DWORD, void*, DWORD, void*))
ORIG(BOOL,    CreateProcessW, (LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION))
ORIG(BOOL,    CreateProcessA, (LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION))
ORIG(HMODULE, LoadLibraryW, (LPCWSTR))
ORIG(HMODULE, LoadLibraryA, (LPCSTR))
ORIG(HMODULE, LoadLibraryExW, (LPCWSTR, HANDLE, DWORD))
ORIG(HMODULE, LoadLibraryExA, (LPCSTR, HANDLE, DWORD))
ORIG(FARPROC, GetProcAddress, (HMODULE, LPCSTR))
ORIG(BOOL,    Module32FirstW, (HANDLE, LPMODULEENTRY32W))
ORIG(BOOL,    Module32NextW, (HANDLE, LPMODULEENTRY32W))
ORIG(BOOL,    Module32First, (HANDLE, LPMODULEENTRY32))
ORIG(BOOL,    Module32Next, (HANDLE, LPMODULEENTRY32))
ORIG(BOOL,    EnumProcessModules, (HANDLE, HMODULE*, DWORD, LPDWORD))

/* DYNAMIC_TIME_ZONE_INFORMATION(与系统真实布局一致:
 * TimeZoneKeyName 在 DynamicDaylightTimeDisabled(BOOLEAN) 之前!) */
typedef struct _PG_DDTZI {
    LONG Bias;
    WCHAR StandardName[32];
    SYSTEMTIME StandardDate;
    LONG StandardBias;
    WCHAR DaylightName[32];
    SYSTEMTIME DaylightDate;
    LONG DaylightBias;
    WCHAR TimeZoneKeyName[128];
    BOOLEAN DynamicDaylightTimeDisabled;
    WCHAR DynamicDaylightTimeDisplayName[128];
} PG_DDTZI;

/* 前置声明所有 stub */
#define STUB(ret, name, args) static ret WINAPI H_##name args;
STUB(BOOL,    GetUserNameW, (LPWSTR, LPDWORD))
STUB(BOOL,    GetUserNameA, (LPSTR, LPDWORD))
STUB(BOOLEAN, GetUserNameExW, (int, LPWSTR, PULONG))
STUB(BOOLEAN, GetUserNameExA, (int, LPSTR, PULONG))
STUB(BOOL,    GetComputerNameW, (LPWSTR, LPDWORD))
STUB(BOOL,    GetComputerNameA, (LPSTR, LPDWORD))
STUB(BOOL,    GetComputerNameExW, (int, LPWSTR, LPDWORD))
STUB(BOOL,    GetComputerNameExA, (int, LPSTR, LPDWORD))
STUB(int,     gethostname, (char*, int))
STUB(int,     GetLocaleInfoW, (LCID, LCTYPE, LPWSTR, int))
STUB(int,     GetLocaleInfoA, (LCID, LCTYPE, LPSTR, int))
STUB(LCID,    GetUserDefaultLCID, (void))
STUB(LCID,    GetSystemDefaultLCID, (void))
STUB(LANGID,  GetUserDefaultLangID, (void))
STUB(LANGID,  GetSystemDefaultLangID, (void))
STUB(LANGID,  GetUserDefaultUILanguage, (void))
STUB(LANGID,  GetSystemDefaultUILanguage, (void))
STUB(int,     GetUserDefaultLocaleName, (LPWSTR, int))
STUB(int,     GetSystemDefaultLocaleName, (LPWSTR, int))
STUB(DWORD,   GetUserGeoID, (DWORD))
STUB(DWORD,   GetTimeZoneInformation, (LPTIME_ZONE_INFORMATION))
STUB(DWORD,   GetDynamicTimeZoneInformation, (void*))
STUB(BOOL,    GetTimeZoneInformationForYear, (WORD, void*, LPTIME_ZONE_INFORMATION))
STUB(void,    GetSystemInfo, (LPSYSTEM_INFO))
STUB(void,    GetNativeSystemInfo, (LPSYSTEM_INFO))
STUB(BOOL,    GlobalMemoryStatusEx, (LPMEMORYSTATUSEX))
STUB(BOOL,    GetPhysicallyInstalledSystemMemory, (PULONGLONG))
STUB(BOOL,    GetSystemPowerStatus, (LPSYSTEM_POWER_STATUS))
STUB(DWORD,   GetEnvironmentVariableW, (LPCWSTR, LPWSTR, DWORD))
STUB(DWORD,   GetEnvironmentVariableA, (LPCSTR, LPSTR, DWORD))
STUB(LPWSTR,  GetEnvironmentStringsW, (void))
STUB(LSTATUS, RegOpenKeyExW, (HKEY, LPCWSTR, DWORD, REGSAM, PHKEY))
STUB(LSTATUS, RegOpenKeyExA, (HKEY, LPCSTR, DWORD, REGSAM, PHKEY))
STUB(LSTATUS, RegCreateKeyExW, (HKEY, LPCWSTR, DWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD))
STUB(LSTATUS, RegCreateKeyExA, (HKEY, LPCSTR, DWORD, LPSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY, LPDWORD))
STUB(LSTATUS, RegQueryValueExW, (HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD))
STUB(LSTATUS, RegQueryValueExA, (HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD))
STUB(LSTATUS, RegGetValueW, (HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD))
STUB(LSTATUS, RegGetValueA, (HKEY, LPCSTR, LPCSTR, DWORD, LPDWORD, PVOID, LPDWORD))
STUB(LSTATUS, RegCloseKey, (HKEY))
STUB(DWORD,   GetExtendedTcpTable, (PVOID, PDWORD, BOOL, ULONG, int, ULONG))
STUB(DWORD,   GetExtendedUdpTable, (PVOID, PDWORD, BOOL, ULONG, int, ULONG))
STUB(ULONG,   GetAdaptersAddresses, (ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG))
STUB(HHOOK,   SetWindowsHookExW, (int, HOOKPROC, HINSTANCE, DWORD))
STUB(HHOOK,   SetWindowsHookExA, (int, HOOKPROC, HINSTANCE, DWORD))
STUB(SHORT,   GetAsyncKeyState, (int))
STUB(SHORT,   GetKeyState, (int))
STUB(BOOL,    GetKeyboardState, (PBYTE))
STUB(HANDLE,  GetClipboardData, (UINT))
STUB(HWND,    GetForegroundWindow, (void))
STUB(int,     GetWindowTextW, (HWND, LPWSTR, int))
STUB(int,     GetSystemMetrics, (int))
STUB(BOOL,    GetLastInputInfo, (void*))
STUB(ULONGLONG, GetTickCount64, (void))
STUB(BOOL,    EnumDisplayDevicesW, (LPCWSTR, DWORD, PDISPLAY_DEVICEW, DWORD))
STUB(UINT,    GetSystemFirmwareTable, (DWORD, DWORD, PVOID, DWORD))
STUB(HRESULT, CoCreateInstance, (REFCLSID, LPUNKNOWN, DWORD, REFIID, PVOID*))
STUB(HRESULT, CoCreateInstanceEx, (REFCLSID, LPUNKNOWN, DWORD, void*, DWORD, void*))
STUB(BOOL,    CreateProcessW, (LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION))
STUB(BOOL,    CreateProcessA, (LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCSTR, LPSTARTUPINFOA, LPPROCESS_INFORMATION))
STUB(HMODULE, LoadLibraryW, (LPCWSTR))
STUB(HMODULE, LoadLibraryA, (LPCSTR))
STUB(HMODULE, LoadLibraryExW, (LPCWSTR, HANDLE, DWORD))
STUB(HMODULE, LoadLibraryExA, (LPCSTR, HANDLE, DWORD))
STUB(FARPROC, GetProcAddress, (HMODULE, LPCSTR))
STUB(BOOL,    Module32FirstW, (HANDLE, LPMODULEENTRY32W))
STUB(BOOL,    Module32NextW, (HANDLE, LPMODULEENTRY32W))
STUB(BOOL,    Module32First, (HANDLE, LPMODULEENTRY32))
STUB(BOOL,    Module32Next, (HANDLE, LPMODULEENTRY32))
STUB(BOOL,    EnumProcessModules, (HANDLE, HMODULE*, DWORD, LPDWORD))
STUB(BOOL,    Process32FirstW, (HANDLE, LPPROCESSENTRY32W))
STUB(BOOL,    Process32NextW, (HANDLE, LPPROCESSENTRY32W))
STUB(BOOL,    Process32First, (HANDLE, LPPROCESSENTRY32))
STUB(BOOL,    Process32Next, (HANDLE, LPPROCESSENTRY32))
STUB(DWORD,   WlanEnumInterfaces, (HANDLE, void*, void*))
STUB(DWORD,   WlanGetAvailableNetworkList, (HANDLE, const void*, DWORD, void*, void*))
STUB(DWORD,   WlanGetNetworkBssList, (HANDLE, const void*, const void*, int, DWORD, int, void*, void*))
STUB(LSTATUS, RegEnumKeyExW, (HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPWSTR, LPDWORD, PFILETIME))
STUB(LSTATUS, RegEnumKeyExA, (HKEY, DWORD, LPSTR, LPDWORD, LPDWORD, LPSTR, LPDWORD, PFILETIME))
STUB(LSTATUS, RegEnumKeyW, (HKEY, DWORD, LPWSTR, LPDWORD))
STUB(LSTATUS, RegEnumKeyA, (HKEY, DWORD, LPSTR, LPDWORD))
STUB(LSTATUS, RegEnumValueW, (HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD))
STUB(LSTATUS, RegEnumValueA, (HKEY, DWORD, LPSTR, LPDWORD, LPDWORD, LPDWORD, LPBYTE, LPDWORD))
STUB(int,     getaddrinfo, (const char*, const char*, void*, void*))
STUB(int,     GetAddrInfoW, (const wchar_t*, const wchar_t*, void*, void*))
STUB(DWORD,   NetWkstaGetInfo, (wchar_t*, int, BYTE**))

/* ------------------------------------------------------------------ */
/* 目标函数表(按唯一函数名匹配,忽略 dll 提示,规避 apiset 转发)        */
/* ------------------------------------------------------------------ */
/* 类别位(debug.mask 运行时二分用):
 * 1=身份 2=区域时区 4=硬件 8=注册表 16=网络 32=用户操作 64=开机时长
 * 128=WMI 256=反探测 512=加载器/进程 */
typedef struct { const char* name; void* stub; unsigned cat; } TGT;
static TGT g_targets[] = {
    {"GetUserNameW", (void*)H_GetUserNameW, 1},
    {"GetUserNameA", (void*)H_GetUserNameA, 1},
    {"GetUserNameExW", (void*)H_GetUserNameExW, 1},
    {"GetUserNameExA", (void*)H_GetUserNameExA, 1},
    {"GetComputerNameW", (void*)H_GetComputerNameW, 1},
    {"GetComputerNameA", (void*)H_GetComputerNameA, 1},
    {"GetComputerNameExW", (void*)H_GetComputerNameExW, 1},
    {"GetComputerNameExA", (void*)H_GetComputerNameExA, 1},
    {"gethostname", (void*)H_gethostname, 1},
    {"GetLocaleInfoW", (void*)H_GetLocaleInfoW, 2},
    {"GetLocaleInfoA", (void*)H_GetLocaleInfoA, 2},
    {"GetUserDefaultLCID", (void*)H_GetUserDefaultLCID, 2},
    {"GetSystemDefaultLCID", (void*)H_GetSystemDefaultLCID, 2},
    {"GetUserDefaultLangID", (void*)H_GetUserDefaultLangID, 2},
    {"GetSystemDefaultLangID", (void*)H_GetSystemDefaultLangID, 2},
    {"GetUserDefaultUILanguage", (void*)H_GetUserDefaultUILanguage, 2},
    {"GetSystemDefaultUILanguage", (void*)H_GetSystemDefaultUILanguage, 2},
    {"GetUserDefaultLocaleName", (void*)H_GetUserDefaultLocaleName, 2},
    {"GetSystemDefaultLocaleName", (void*)H_GetSystemDefaultLocaleName, 2},
    {"GetUserGeoID", (void*)H_GetUserGeoID, 2},
    {"GetTimeZoneInformation", (void*)H_GetTimeZoneInformation, 2},
    {"GetDynamicTimeZoneInformation", (void*)H_GetDynamicTimeZoneInformation, 2},
    {"GetTimeZoneInformationForYear", (void*)H_GetTimeZoneInformationForYear, 2},
    {"GetSystemInfo", (void*)H_GetSystemInfo, 4},
    {"GetNativeSystemInfo", (void*)H_GetNativeSystemInfo, 4},
    {"GlobalMemoryStatusEx", (void*)H_GlobalMemoryStatusEx, 4},
    {"GetPhysicallyInstalledSystemMemory", (void*)H_GetPhysicallyInstalledSystemMemory, 4},
    {"GetSystemPowerStatus", (void*)H_GetSystemPowerStatus, 4},
    {"EnumDisplayDevicesW", (void*)H_EnumDisplayDevicesW, 4},
    {"GetSystemFirmwareTable", (void*)H_GetSystemFirmwareTable, 4},
    {"GetEnvironmentVariableW", (void*)H_GetEnvironmentVariableW, 1},
    {"GetEnvironmentVariableA", (void*)H_GetEnvironmentVariableA, 1},
    {"GetEnvironmentStringsW", (void*)H_GetEnvironmentStringsW, 1},
    {"RegOpenKeyExW", (void*)H_RegOpenKeyExW, 8},
    {"RegOpenKeyExA", (void*)H_RegOpenKeyExA, 8},
    {"RegCreateKeyExW", (void*)H_RegCreateKeyExW, 8},
    {"RegCreateKeyExA", (void*)H_RegCreateKeyExA, 8},
    {"RegQueryValueExW", (void*)H_RegQueryValueExW, 8},
    {"RegQueryValueExA", (void*)H_RegQueryValueExA, 8},
    {"RegGetValueW", (void*)H_RegGetValueW, 8},
    {"RegGetValueA", (void*)H_RegGetValueA, 8},
    {"RegCloseKey", (void*)H_RegCloseKey, 8},
    {"GetExtendedTcpTable", (void*)H_GetExtendedTcpTable, 16},
    {"GetExtendedUdpTable", (void*)H_GetExtendedUdpTable, 16},
    {"GetAdaptersAddresses", (void*)H_GetAdaptersAddresses, 16},
    {"SetWindowsHookExW", (void*)H_SetWindowsHookExW, 32},
    {"SetWindowsHookExA", (void*)H_SetWindowsHookExA, 32},
    {"GetAsyncKeyState", (void*)H_GetAsyncKeyState, 32},
    {"GetKeyState", (void*)H_GetKeyState, 32},
    {"GetKeyboardState", (void*)H_GetKeyboardState, 32},
    {"GetClipboardData", (void*)H_GetClipboardData, 32},
    {"GetForegroundWindow", (void*)H_GetForegroundWindow, 32},
    {"GetWindowTextW", (void*)H_GetWindowTextW, 32},
    {"GetSystemMetrics", (void*)H_GetSystemMetrics, 32},
    {"GetLastInputInfo", (void*)H_GetLastInputInfo, 32},
    {"GetTickCount64", (void*)H_GetTickCount64, 64},
    {"CoCreateInstance", (void*)H_CoCreateInstance, 128},
    {"CoCreateInstanceEx", (void*)H_CoCreateInstanceEx, 128},
    {"Module32FirstW", (void*)H_Module32FirstW, 256},
    {"Module32NextW", (void*)H_Module32NextW, 256},
    {"Module32First", (void*)H_Module32First, 256},
    {"Module32Next", (void*)H_Module32Next, 256},
    {"EnumProcessModules", (void*)H_EnumProcessModules, 256},
    {"K32EnumProcessModules", (void*)H_EnumProcessModules, 256},
    {"CreateProcessW", (void*)H_CreateProcessW, 512},
    {"CreateProcessA", (void*)H_CreateProcessA, 512},
    {"LoadLibraryW", (void*)H_LoadLibraryW, 512},
    {"LoadLibraryA", (void*)H_LoadLibraryA, 512},
    {"LoadLibraryExW", (void*)H_LoadLibraryExW, 512},
    {"LoadLibraryExA", (void*)H_LoadLibraryExA, 512},
    {"GetProcAddress", (void*)H_GetProcAddress, 512},
    {"Process32FirstW", (void*)H_Process32FirstW, 1024},
    {"Process32NextW", (void*)H_Process32NextW, 1024},
    {"Process32First", (void*)H_Process32First, 1024},
    {"Process32Next", (void*)H_Process32Next, 1024},
    {"WlanEnumInterfaces", (void*)H_WlanEnumInterfaces, 16},
    {"WlanGetAvailableNetworkList", (void*)H_WlanGetAvailableNetworkList, 16},
    {"WlanGetNetworkBssList", (void*)H_WlanGetNetworkBssList, 16},
    {"RegEnumKeyExW", (void*)H_RegEnumKeyExW, 8},
    {"RegEnumKeyExA", (void*)H_RegEnumKeyExA, 8},
    {"RegEnumKeyW", (void*)H_RegEnumKeyW, 8},
    {"RegEnumKeyA", (void*)H_RegEnumKeyA, 8},
    {"RegEnumValueW", (void*)H_RegEnumValueW, 8},
    {"RegEnumValueA", (void*)H_RegEnumValueA, 8},
    {"getaddrinfo", (void*)H_getaddrinfo, 16},
    {"GetAddrInfoW", (void*)H_GetAddrInfoW, 16},
    {"NetWkstaGetInfo", (void*)H_NetWkstaGetInfo, 1},
};
static const int g_targetN = (int)(sizeof(g_targets) / sizeof(g_targets[0]));
static unsigned g_mask = 0x3FF;

static void* find_stub(const char* fn)
{
    for (int i = 0; i < g_targetN; ++i)
        if (!strcmp(g_targets[i].name, fn)) {
            if (!(g_mask & g_targets[i].cat)) return NULL;
            return g_targets[i].stub;
        }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* 注册表句柄 -> 路径 追踪                                             */
/* ------------------------------------------------------------------ */
static CRITICAL_SECTION g_regLock;
static struct { HKEY h; wchar_t path[520]; } g_regMap[384];
static int g_regMapN = 0;

static const wchar_t* root_name(HKEY h)
{
    if (h == HKEY_LOCAL_MACHINE) return L"hklm";
    if (h == HKEY_CURRENT_USER)  return L"hkcu";
    if (h == HKEY_CLASSES_ROOT)  return L"hkcr";
    if (h == HKEY_USERS)         return L"hku";
    if (h == HKEY_CURRENT_CONFIG) return L"hkcc";
    return NULL;
}
static BOOL reg_path_of(HKEY h, wchar_t* out, size_t outn)
{
    const wchar_t* r = root_name(h);
    if (r) { wcsncpy(out, r, outn - 1); out[outn-1] = 0; return TRUE; }
    BOOL found = FALSE;
    EnterCriticalSection(&g_regLock);
    for (int i = 0; i < g_regMapN; ++i)
        if (g_regMap[i].h == h) { wcsncpy(out, g_regMap[i].path, outn-1); out[outn-1]=0; found = TRUE; break; }
    LeaveCriticalSection(&g_regLock);
    return found;
}
static void reg_track(HKEY parent, const wchar_t* sub, HKEY newh)
{
    wchar_t pp[520], full[520];
    if (!reg_path_of(parent, pp, 520)) return;
    if (sub && *sub) { wcsncpy(full, pp, 519); full[519]=0;
        size_t l = wcslen(full);
        _snwprintf(full + l, 520 - l, L"\\%s", sub);
        full[519] = 0;
    } else { wcsncpy(full, pp, 519); full[519] = 0; }
    EnterCriticalSection(&g_regLock);
    for (int i = 0; i < g_regMapN; ++i)
        if (g_regMap[i].h == newh) { wcsncpy(g_regMap[i].path, full, 519); g_regMap[i].path[519]=0; LeaveCriticalSection(&g_regLock); return; }
    if (g_regMapN < 384) {
        g_regMap[g_regMapN].h = newh;
        wcsncpy(g_regMap[g_regMapN].path, full, 519);
        g_regMap[g_regMapN].path[519] = 0;
        g_regMapN++;
    }
    LeaveCriticalSection(&g_regLock);
}
static void reg_untrack(HKEY h)
{
    EnterCriticalSection(&g_regLock);
    for (int i = 0; i < g_regMapN; ++i)
        if (g_regMap[i].h == h) {
            g_regMap[i] = g_regMap[g_regMapN - 1];
            g_regMapN--;
            break;
        }
    LeaveCriticalSection(&g_regLock);
}

/* 敏感注册表值改写。返回 1=已改写 -1=缓冲不足(调用方应回 ERROR_MORE_DATA)。 */
static int set_sz_w(const wchar_t* v, DWORD* type, BYTE* data, DWORD* cbData)
{
    DWORD need = (DWORD)((wcslen(v) + 1) * sizeof(WCHAR));
    if (type) *type = REG_SZ;
    if (!data || !cbData) return 0;
    if (*cbData < need) { memset(data, 0, *cbData); *cbData = need; return -1; }
    memcpy(data, v, need);
    *cbData = need;
    return 1;
}
static int set_dw(DWORD v, DWORD* type, BYTE* data, DWORD* cbData)
{
    if (type) *type = REG_DWORD;
    if (!data || !cbData) return 0;
    if (*cbData < 4) { memset(data, 0, *cbData); *cbData = 4; return -1; }
    memcpy(data, &v, 4);
    *cbData = 4;
    return 1;
}
static int set_sz_a(const wchar_t* v, DWORD* type, BYTE* data, DWORD* cbData)
{
    char a[256] = {0};
    WideCharToMultiByte(CP_UTF8, 0, v, -1, a, 256, NULL, NULL);
    DWORD need = (DWORD)strlen(a) + 1;
    if (type) *type = REG_SZ;
    if (!data || !cbData) return 0;
    if (*cbData < need) { memset(data, 0, *cbData); *cbData = need; return -1; }
    memcpy(data, a, need);
    *cbData = need;
    return 1;
}

static int pg_rewrite_value_w(const wchar_t* path, const wchar_t* name, DWORD* type, BYTE* data, DWORD* cbData, int ansi)
{
#define SZ(v) (ansi ? set_sz_a((v), type, data, cbData) : set_sz_w((v), type, data, cbData))
    if (!path || !name || !data || !cbData || !*cbData) return 0;
    wchar_t lp[520], ln[128];
    wcsncpy(lp, path, 519); lp[519] = 0; lower_w(lp);
    wcsncpy(ln, name, 127); ln[127] = 0; lower_w(ln);

    if (stristr_w(lp, L"\\microsoft\\cryptography") && !wcscmp(ln, L"machineguid"))
        return SZ(CFGW(L"identity.machineguid", L"00000000-0000-0000-0000-000000000000"));

    if (stristr_w(lp, L"\\control\\timezoneinformation")) {
        if (!wcscmp(ln, L"bias") || !wcscmp(ln, L"activetimebias"))
            return set_dw((DWORD)CFGI(L"locale.tzbias", 300), type, data, cbData);
        if (!wcscmp(ln, L"daylightbias") || !wcscmp(ln, L"standardbias"))
            return set_dw(0, type, data, cbData);
        if (!wcscmp(ln, L"timezonename") || !wcscmp(ln, L"standardname"))
            return SZ(CFGW(L"locale.tzstdname", L"Eastern Standard Time"));
        if (!wcscmp(ln, L"daylightname"))
            return SZ(CFGW(L"locale.tzdayname", L"Eastern Daylight Time"));
    }
    if (stristr_w(lp, L"centralprocessor")) {
        if (!wcscmp(ln, L"processornamestring"))
            return SZ(CFGW(L"hardware.cpuname", L"Huawei Kunpeng 920S"));
        if (!wcscmp(ln, L"vendoridentifier"))
            return SZ(CFGW(L"hardware.cpuvendor", L"Huawei"));
        if (!wcscmp(ln, L"identifier"))
            return SZ(CFGW(L"hardware.cpuident", L"Huawei Family 6 Model 0 Stepping 1"));
        if (!wcscmp(ln, L"~mhz"))
            return set_dw(2600, type, data, cbData);
    }
    if (stristr_w(lp, L"\\control\\computername") && !wcscmp(ln, L"computername"))
        return SZ(CFGW(L"identity.computer", L"HUAWEI-PC"));

    if (ends_with_w(lp, L"\\microsoft\\windows nt\\currentversion")) {
        if (!wcscmp(ln, L"productid"))
            return SZ(CFGW(L"identity.productid", L"00330-80000-00000-AA123"));
        if (!wcscmp(ln, L"registeredowner"))
            return SZ(CFGW(L"identity.username", L"Alex"));
        if (!wcscmp(ln, L"installdate"))
            return set_dw(1735689600, type, data, cbData);
    }
    if (stristr_w(lp, L"\\internet settings")) {
        if (!wcscmp(ln, L"proxyenable")) return set_dw(0, type, data, cbData);
        if (!wcscmp(ln, L"proxyserver") || !wcscmp(ln, L"autoconfigurl"))
            return SZ(L"");
    }
    if (stristr_w(lp, L"\\sqmclient") && !wcscmp(ln, L"machineid"))
        return SZ(g_fakeGuid2);
    /* 安全状态补强:SecureBoot 看起来正常开启 */
    if (stristr_w(lp, L"secureboot") && !wcscmp(ln, L"uefisecurebootenabled"))
        return set_dw(1, type, data, cbData);
    return 0;
#undef SZ
}
static int pg_rewrite_value_a(const char* path, const char* name, DWORD* type, BYTE* data, DWORD* cbData)
{
    wchar_t pw[520] = {0}, nw[128] = {0};
    if (path) MultiByteToWideChar(CP_UTF8, 0, path, -1, pw, 520);
    if (name) MultiByteToWideChar(CP_UTF8, 0, name, -1, nw, 128);
    return pg_rewrite_value_w(pw, nw, type, data, cbData, 1);
}

/* ---------- 弹窗审批(ask.mode=1:读取前问 broker,用户三选;去重+超时默认伪装) ---------- */
typedef struct { char api[48]; int action; } ASKED;   /* 0=伪装(默认) 1=放行真实 2=拒绝 */
static ASKED g_asked[64]; static int g_askedN = 0; static CRITICAL_SECTION g_askLock;

static int ask_decide(const char* api, const char* cat)
{
    if (!CFGI(L"ask.mode", 0)) return 0;
    int action = -1;
    EnterCriticalSection(&g_askLock);
    for (int i = 0; i < g_askedN; ++i)
        if (!strcmp(g_asked[i].api, api)) { action = g_asked[i].action; break; }
    LeaveCriticalSection(&g_askLock);
    if (action >= 0) return action;

    log_hit("ask", api);   /* 仅首次询问时记录,顺带确保 WSA 就绪 */

    action = 0;   /* 超时/离线默认:喂伪装值 */
    do {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) break;
        int tmo = CFGI(L"ask.timeout_ms", 4000);
        DWORD to = (DWORD)tmo;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&to, sizeof(to));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&to, sizeof(to));
        SOCKADDR_IN a; memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET; a.sin_port = htons((u_short)CFGI(L"ask.port", 27890));
        a.sin_addr.s_addr = htonl(0x7F000001);
        if (connect(s, (SOCKADDR*)&a, sizeof(a)) != 0) { closesocket(s); break; }
        char body[512], req[1024];
        int bl = _snprintf(body, sizeof(body) - 1,
                 "{\"pid\":%lu,\"exe\":\"%s\",\"api\":\"%s\",\"cat\":\"%s\",\"timeoutMs\":%d}",
                 (unsigned long)GetCurrentProcessId(), g_exeNameA, api, cat, tmo);
        if (bl < 0) bl = 0;
        body[bl] = 0;
        int rl = _snprintf(req, sizeof(req) - 1,
                 "POST /api/ask HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                 "Content-Length: %d\r\nConnection: close\r\n\r\n%s", bl, body);
        if (rl < 0) rl = 0;
        req[rl] = 0;
        if (send(s, req, rl, 0) <= 0) { closesocket(s); break; }
        char resp[1024]; int got = 0, n;
        while (got < (int)sizeof(resp) - 1 && (n = recv(s, resp + got, (int)sizeof(resp) - 1 - got, 0)) > 0) got += n;
        closesocket(s);
        if (got < 0) got = 0;
        resp[got] = 0;
        const char* p = strstr(resp, "\"action\"");
        if (p && (p = strchr(p, ':')) != NULL) {
            ++p; while (*p == ' ' || *p == '\"') ++p;
            if (!_strnicmp(p, "pass", 4)) action = 1;
            else if (!_strnicmp(p, "deny", 4)) action = 2;
            else action = 0;
        }
    } while (0);

    EnterCriticalSection(&g_askLock);
    if (g_askedN < 64) { lstrcpynA(g_asked[g_askedN].api, api, 47); g_asked[g_askedN].action = action; ++g_askedN; }
    LeaveCriticalSection(&g_askLock);
    return action;
}

/* ------------------------------------------------------------------ */
/* 各类 stub 实现                                                      */
/* ------------------------------------------------------------------ */

/* ---------- 身份 ---------- */
static BOOL WINAPI H_GetUserNameW(LPWSTR buf, LPDWORD pcb)
{
    if (!spoof_identity() || !pcb) return O_GetUserNameW(buf, pcb);
    const wchar_t* u = CFGW(L"identity.username", L"Alex");
    DWORD need = (DWORD)wcslen(u) + 1;
    if (*pcb < need) { *pcb = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (buf) wcscpy(buf, u);
    *pcb = need;
    log_hit("identity", "GetUserNameW");
    return TRUE;
}
static BOOL WINAPI H_GetUserNameA(LPSTR buf, LPDWORD pcb)
{
    if (!spoof_identity() || !pcb) return O_GetUserNameA(buf, pcb);
    char a[256] = {0};
    WideCharToMultiByte(CP_UTF8, 0, CFGW(L"identity.username", L"Alex"), -1, a, 256, NULL, NULL);
    DWORD need = (DWORD)strlen(a) + 1;
    if (*pcb < need) { *pcb = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (buf) strcpy(buf, a);
    *pcb = need;
    log_hit("identity", "GetUserNameA");
    return TRUE;
}
static BOOLEAN WINAPI H_GetUserNameExW(int fmt, LPWSTR buf, PULONG pcb)
{
    if (!spoof_identity() || !pcb) return O_GetUserNameExW(fmt, buf, pcb);
    wchar_t tmp[300];
    if (fmt == 2 || fmt == 7 || fmt == 9 || fmt == 12)
        _snwprintf(tmp, 300, L"%s\\%s", CFGW(L"identity.computer", L"HUAWEI-PC"), CFGW(L"identity.username", L"Alex"));
    else
        _snwprintf(tmp, 300, L"%s", CFGW(L"identity.username", L"Alex"));
    tmp[299] = 0;
    ULONG need = (ULONG)wcslen(tmp) + 1;
    if (*pcb < need) { *pcb = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (buf) wcscpy(buf, tmp);
    *pcb = (ULONG)wcslen(tmp);
    log_hit("identity", "GetUserNameExW");
    return 1;
}
static BOOLEAN WINAPI H_GetUserNameExA(int fmt, LPSTR buf, PULONG pcb)
{
    if (!spoof_identity() || !pcb) return O_GetUserNameExA(fmt, buf, pcb);
    wchar_t tmp[300];
    if (fmt == 2 || fmt == 7 || fmt == 9 || fmt == 12)
        _snwprintf(tmp, 300, L"%s\\%s", CFGW(L"identity.computer", L"HUAWEI-PC"), CFGW(L"identity.username", L"Alex"));
    else
        _snwprintf(tmp, 300, L"%s", CFGW(L"identity.username", L"Alex"));
    tmp[299] = 0;
    char a[300] = {0};
    WideCharToMultiByte(CP_UTF8, 0, tmp, -1, a, 300, NULL, NULL);
    ULONG need = (ULONG)strlen(a) + 1;
    if (*pcb < need) { *pcb = need; SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (buf) strcpy(buf, a);
    *pcb = (ULONG)strlen(a);
    log_hit("identity", "GetUserNameExA");
    return 1;
}
static BOOL WINAPI H_GetComputerNameW(LPWSTR buf, LPDWORD n)
{
    if (!spoof_identity() || !n) return O_GetComputerNameW(buf, n);
    const wchar_t* c = CFGW(L"identity.computer", L"HUAWEI-PC");
    DWORD need = (DWORD)wcslen(c) + 1;
    if (*n < need) { *n = need; SetLastError(ERROR_BUFFER_OVERFLOW); return FALSE; }
    if (buf) wcscpy(buf, c);
    *n = (DWORD)wcslen(c);
    log_hit("identity", "GetComputerNameW");
    return TRUE;
}
static BOOL WINAPI H_GetComputerNameA(LPSTR buf, LPDWORD n)
{
    if (!spoof_identity() || !n) return O_GetComputerNameA(buf, n);
    char a[256] = {0};
    WideCharToMultiByte(CP_UTF8, 0, CFGW(L"identity.computer", L"HUAWEI-PC"), -1, a, 256, NULL, NULL);
    DWORD need = (DWORD)strlen(a) + 1;
    if (*n < need) { *n = need; SetLastError(ERROR_BUFFER_OVERFLOW); return FALSE; }
    if (buf) strcpy(buf, a);
    *n = (DWORD)strlen(a);
    log_hit("identity", "GetComputerNameA");
    return TRUE;
}
static BOOL WINAPI H_GetComputerNameExW(int fmt, LPWSTR buf, LPDWORD n)
{
    if (!spoof_identity() || !n) return O_GetComputerNameExW(fmt, buf, n);
    const wchar_t* c = CFGW(L"identity.computer", L"HUAWEI-PC");
    const wchar_t* v;
    if (fmt == 2 || fmt == 6) v = L"";            /* DnsDomain */
    else if (fmt == 3 || fmt == 7) v = c;         /* DnsFQDN(无域) */
    else v = c;
    DWORD need = (DWORD)wcslen(v) + 1;
    if (*n < need) { *n = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
    if (buf) wcscpy(buf, v);
    *n = (DWORD)wcslen(v);
    log_hit("identity", "GetComputerNameExW");
    return TRUE;
}
static BOOL WINAPI H_GetComputerNameExA(int fmt, LPSTR buf, LPDWORD n)
{
    if (!spoof_identity() || !n) return O_GetComputerNameExA(fmt, buf, n);
    const wchar_t* c = CFGW(L"identity.computer", L"HUAWEI-PC");
    const wchar_t* v = (fmt == 2 || fmt == 6) ? L"" : c;
    char a[256] = {0};
    WideCharToMultiByte(CP_UTF8, 0, v, -1, a, 256, NULL, NULL);
    DWORD need = (DWORD)strlen(a) + 1;
    if (*n < need) { *n = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
    if (buf) strcpy(buf, a);
    *n = (DWORD)strlen(a);
    log_hit("identity", "GetComputerNameExA");
    return TRUE;
}
static int WINAPI H_gethostname(char* name, int len)
{
    int r = O_gethostname(name, len);
    if (spoof_identity() && name && len > 0) {
        WideCharToMultiByte(CP_UTF8, 0, CFGW(L"identity.computer", L"HUAWEI-PC"), -1, name, len, NULL, NULL);
        name[len-1] = 0;
        log_hit("identity", "gethostname");
    }
    return r;
}

/* ---------- 区域/时区 ---------- */
static LCID WINAPI H_GetUserDefaultLCID(void)   { LCID v = spoof_locale() ? 0x0409 : O_GetUserDefaultLCID();   log_hit("locale","GetUserDefaultLCID");   return v; }
static LCID WINAPI H_GetSystemDefaultLCID(void) { LCID v = spoof_locale() ? 0x0409 : O_GetSystemDefaultLCID(); log_hit("locale","GetSystemDefaultLCID"); return v; }
static LANGID WINAPI H_GetUserDefaultLangID(void)   { LANGID v = spoof_locale() ? 0x0409 : O_GetUserDefaultLangID();   log_hit("locale","GetUserDefaultLangID");   return v; }
static LANGID WINAPI H_GetSystemDefaultLangID(void) { LANGID v = spoof_locale() ? 0x0409 : O_GetSystemDefaultLangID(); log_hit("locale","GetSystemDefaultLangID"); return v; }
static LANGID WINAPI H_GetUserDefaultUILanguage(void)   { LANGID v = spoof_locale() ? 0x0409 : O_GetUserDefaultUILanguage();   log_hit("locale","GetUserDefaultUILanguage");   return v; }
static LANGID WINAPI H_GetSystemDefaultUILanguage(void) { LANGID v = spoof_locale() ? 0x0409 : O_GetSystemDefaultUILanguage(); log_hit("locale","GetSystemDefaultUILanguage"); return v; }
static int WINAPI H_GetUserDefaultLocaleName(LPWSTR buf, int cch)
{
    if (!spoof_locale()) return O_GetUserDefaultLocaleName(buf, cch);
    const wchar_t* v = CFGW(L"locale.name", L"en-US");
    int need = (int)wcslen(v) + 1;
    if (buf && cch >= need) { wcscpy(buf, v); log_hit("locale", "GetUserDefaultLocaleName"); return need; }
    return need;
}
static int WINAPI H_GetSystemDefaultLocaleName(LPWSTR buf, int cch)
{
    if (!spoof_locale()) return O_GetSystemDefaultLocaleName(buf, cch);
    const wchar_t* v = CFGW(L"locale.name", L"en-US");
    int need = (int)wcslen(v) + 1;
    if (buf && cch >= need) { wcscpy(buf, v); log_hit("locale", "GetSystemDefaultLocaleName"); return need; }
    return need;
}
static DWORD WINAPI H_GetUserGeoID(DWORD geoClass)
{
    if (!spoof_locale()) return O_GetUserGeoID(geoClass);
    log_hit("locale", "GetUserGeoID");
    return (DWORD)CFGI(L"locale.geoid", 244);
}
static int WINAPI H_GetLocaleInfoW(LCID lc, LCTYPE ty, LPWSTR buf, int cch)
{
    if (!spoof_locale()) return O_GetLocaleInfoW(lc, ty, buf, cch);
    int r = O_GetLocaleInfoW(0x0409, ty, buf, cch);   /* 借真实 en-US 数据,保证一致性 */
    log_hit("locale", "GetLocaleInfoW");
    return r;
}
static int WINAPI H_GetLocaleInfoA(LCID lc, LCTYPE ty, LPSTR buf, int cch)
{
    if (!spoof_locale()) return O_GetLocaleInfoA(lc, ty, buf, cch);
    int r = O_GetLocaleInfoA(0x0409, ty, buf, cch);
    log_hit("locale", "GetLocaleInfoA");
    return r;
}
static void fill_fake_tzi(LPTIME_ZONE_INFORMATION tz)
{
    memset(tz, 0, sizeof(*tz));
    tz->Bias = (LONG)CFGI(L"locale.tzbias", 300);
    lstrcpynW(tz->StandardName, CFGW(L"locale.tzstdname", L"Eastern Standard Time"), 32);
    lstrcpynW(tz->DaylightName, CFGW(L"locale.tzdayname", L"Eastern Daylight Time"), 32);
}
static DWORD WINAPI H_GetTimeZoneInformation(LPTIME_ZONE_INFORMATION tz)
{
    if (!spoof_locale() || !tz) return O_GetTimeZoneInformation(tz);
    fill_fake_tzi(tz);
    log_hit("locale", "GetTimeZoneInformation");
    return TIME_ZONE_ID_UNKNOWN;
}
static DWORD WINAPI H_GetDynamicTimeZoneInformation(void* pz)
{
    /* 关键教训:必须先走真实调用(系统有每进程副作用,跳过会在退出期崩溃),
     * 再覆盖返回的字段。debug.tzmode=0 直通 / 1 仅 memset(诊断) / 默认=真实+覆盖 */
    int mode = CFGI(L"debug.tzmode", 5);
    if (!spoof_locale() || !pz || mode == 0) return O_GetDynamicTimeZoneInformation(pz);
    if (mode == 1) { memset((PG_DDTZI*)pz, 0, sizeof(PG_DDTZI)); return TIME_ZONE_ID_UNKNOWN; }
    DWORD rr = O_GetDynamicTimeZoneInformation(pz);
    PG_DDTZI* dz = (PG_DDTZI*)pz;
    dz->Bias = (LONG)CFGI(L"locale.tzbias", 300);
    lstrcpynW(dz->StandardName, CFGW(L"locale.tzstdname", L"Eastern Standard Time"), 32);
    lstrcpynW(dz->DaylightName, CFGW(L"locale.tzdayname", L"Eastern Daylight Time"), 32);
    lstrcpynW(dz->TimeZoneKeyName, CFGW(L"locale.tzname", L"Eastern Standard Time"), 128);
    dz->DynamicDaylightTimeDisabled = 1;
    log_hit("locale", "GetDynamicTimeZoneInformation");
    return rr;
}
static BOOL WINAPI H_GetTimeZoneInformationForYear(WORD year, void* pdz, LPTIME_ZONE_INFORMATION tz)
{
    BOOL ok = O_GetTimeZoneInformationForYear(year, pdz, tz);
    if (ok && spoof_locale() && tz) { fill_fake_tzi(tz); log_hit("locale", "GetTimeZoneInformationForYear"); }
    return ok;
}

/* ---------- 硬件 ---------- */
static void patch_sysinfo(LPSYSTEM_INFO si)
{
    int cores = CFGI(L"hardware.cores", 16);
    si->dwNumberOfProcessors = (DWORD)cores;
    si->dwActiveProcessorMask = (cores >= 64) ? ~(ULONGLONG)0 : (((ULONGLONG)1 << cores) - 1);
}
static void WINAPI H_GetSystemInfo(LPSYSTEM_INFO si)
{
    O_GetSystemInfo(si);
    if (spoof_hardware() && si) { patch_sysinfo(si); log_hit("hardware", "GetSystemInfo"); }
}
static void WINAPI H_GetNativeSystemInfo(LPSYSTEM_INFO si)
{
    O_GetNativeSystemInfo(si);
    if (spoof_hardware() && si) { patch_sysinfo(si); log_hit("hardware", "GetNativeSystemInfo"); }
}
static BOOL WINAPI H_GlobalMemoryStatusEx(LPMEMORYSTATUSEX ms)
{
    BOOL ok = O_GlobalMemoryStatusEx(ms);
    if (ok && spoof_hardware() && ms && ms->dwLength >= sizeof(*ms) && ms->ullTotalPhys) {
        unsigned long long fake = (unsigned long long)CFGI(L"hardware.ramgb", 16) * 1073741824ULL;
        double ratio = (double)ms->ullAvailPhys / (double)ms->ullTotalPhys;
        ms->ullTotalPhys = fake;
        ms->ullAvailPhys = (unsigned long long)(fake * ratio);
        log_hit("hardware", "GlobalMemoryStatusEx");
    }
    return ok;
}
static BOOL WINAPI H_GetPhysicallyInstalledSystemMemory(PULONGLONG kb)
{
    if (!spoof_hardware()) return O_GetPhysicallyInstalledSystemMemory(kb);
    if (kb) {
        *kb = (ULONGLONG)CFGI(L"hardware.ramgb", 16) * 1048576ULL;
        log_hit("hardware", "GetPhysicallyInstalledSystemMemory");
        return TRUE;
    }
    return O_GetPhysicallyInstalledSystemMemory(kb);
}
static BOOL WINAPI H_GetSystemPowerStatus(LPSYSTEM_POWER_STATUS ps)
{
    BOOL ok = O_GetSystemPowerStatus(ps);
    if (ok && spoof_hardware() && ps) {
        ps->ACLineStatus = 1;
        ps->BatteryFlag = 128;           /* 无电池 */
        ps->BatteryLifePercent = 100;
        ps->BatteryLifeTime = 0;
        ps->BatteryFullLifeTime = 0;
        log_hit("hardware", "GetSystemPowerStatus");
    }
    return ok;
}
static BOOL WINAPI H_EnumDisplayDevicesW(LPCWSTR dev, DWORD num, PDISPLAY_DEVICEW dd, DWORD flags2)
{
    BOOL ok = O_EnumDisplayDevicesW(dev, num, dd, flags2);
    if (ok && spoof_hardware() && dd) {
        if (!dev) {  /* 枚举显卡适配器 */
            lstrcpynW(dd->DeviceString, CFGW(L"hardware.gpu", L"Intel(R) Iris(R) Xe Graphics"), 128);
            log_hit("hardware", "EnumDisplayDevicesW(gpu)");
        } else {     /* 枚举显示器 */
            lstrcpynW(dd->DeviceString, L"Generic PnP Monitor", 128);
            log_hit("hardware", "EnumDisplayDevicesW(monitor)");
        }
    }
    return ok;
}
static UINT WINAPI H_GetSystemFirmwareTable(DWORD prov, DWORD id, PVOID buf, DWORD size)
{
    if (spoof_firmware()) { log_hit("hardware", "GetSystemFirmwareTable"); return 0; }
    return O_GetSystemFirmwareTable(prov, id, buf, size);
}

/* ---------- 环境变量 ---------- */
static const wchar_t* env_replace_wcs(const wchar_t* name)
{
    if (!_wcsicmp(name, L"USERNAME"))  return CFGW(L"identity.username", L"Alex");
    if (!_wcsicmp(name, L"COMPUTERNAME")) return CFGW(L"identity.computer", L"HUAWEI-PC");
    if (!_wcsicmp(name, L"USERDOMAIN") || !_wcsicmp(name, L"USERDOMAIN_ROAMINGPROFILE"))
        return CFGW(L"identity.domain", L"HUAWEI-PC");
    if (!_wcsicmp(name, L"USERPROFILE")) return g_userProfile;
    if (!_wcsicmp(name, L"HOMEDRIVE"))   return L"C:";
    if (!_wcsicmp(name, L"HOMEPATH"))    return g_homePath;
    if (!_wcsicmp(name, L"LOGONSERVER")) return g_logonServer;
    if (!_wcsicmp(name, L"PROCESSOR_IDENTIFIER")) return g_cpuIdent;
    if (!_wcsicmp(name, L"NUMBER_OF_PROCESSORS")) return g_coresStr;
    return NULL;
}
static DWORD WINAPI H_GetEnvironmentVariableW(LPCWSTR name, LPWSTR buf, DWORD size)
{
    DWORD r = O_GetEnvironmentVariableW(name, buf, size);
    if (!spoof_identity() || !name) return r;
    const wchar_t* rep = env_replace_wcs(name);
    if (!rep) return r;
    DWORD need = (DWORD)wcslen(rep);
    if (buf && size >= need + 1) { wcscpy(buf, rep); log_hit("identity", "GetEnvironmentVariableW"); return need; }
    return need + 1;
}
static DWORD WINAPI H_GetEnvironmentVariableA(LPCSTR name, LPSTR buf, DWORD size)
{
    DWORD r = O_GetEnvironmentVariableA(name, buf, size);
    if (!spoof_identity() || !name) return r;
    wchar_t nw[128] = {0};
    MultiByteToWideChar(CP_UTF8, 0, name, -1, nw, 128);
    const wchar_t* rep = env_replace_wcs(nw);
    if (!rep) return r;
    char a[256] = {0};
    WideCharToMultiByte(CP_UTF8, 0, rep, -1, a, 256, NULL, NULL);
    DWORD need = (DWORD)strlen(a);
    if (buf && size >= need + 1) { strcpy(buf, a); log_hit("identity", "GetEnvironmentVariableA"); return need; }
    return need + 1;
}
static LPWSTR WINAPI H_GetEnvironmentStringsW(void)
{
    LPWSTR blk = O_GetEnvironmentStringsW();
    if (!spoof_identity() || !blk) return blk;
    wchar_t* p = blk;
    while (*p) {
        wchar_t* eq = wcschr(p, L'=');
        if (eq && eq != p) {
            size_t nlen = (size_t)(eq - p);
            wchar_t name[64];
            size_t cp = nlen < 63 ? nlen : 63;
            wcsncpy(name, p, cp); name[cp] = 0;
            const wchar_t* rep = env_replace_wcs(name);
            wchar_t* vstart = eq + 1;
            size_t vlen = wcslen(vstart);
            if (rep) {
                size_t w = wcslen(rep);
                if (w > vlen) w = vlen;
                wmemcpy(vstart, rep, w);
                for (size_t i = w; i < vlen; ++i) vstart[i] = 0;
                log_hit("identity", "GetEnvironmentStringsW");
            }
            p = vstart + vlen + 1;
        } else {
            p += wcslen(p) + 1;
        }
    }
    return blk;
}

/* ---------- 注册表 ---------- */
static LSTATUS WINAPI H_RegOpenKeyExW(HKEY parent, LPCWSTR sub, DWORD opt, REGSAM sam, PHKEY out)
{
    LSTATUS st = O_RegOpenKeyExW(parent, sub, opt, sam, out);
    if (st == 0 && out && *out) reg_track(parent, sub, *out);
    return st;
}
static LSTATUS WINAPI H_RegOpenKeyExA(HKEY parent, LPCSTR sub, DWORD opt, REGSAM sam, PHKEY out)
{
    LSTATUS st = O_RegOpenKeyExA(parent, sub, opt, sam, out);
    if (st == 0 && out && *out) {
        wchar_t wsub[520] = {0};
        if (sub) MultiByteToWideChar(CP_UTF8, 0, sub, -1, wsub, 520);
        reg_track(parent, wsub, *out);
    }
    return st;
}
static LSTATUS WINAPI H_RegCreateKeyExW(HKEY parent, LPCWSTR sub, DWORD res, LPWSTR cls, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp)
{
    LSTATUS st = O_RegCreateKeyExW(parent, sub, res, cls, opt, sam, sa, out, disp);
    if (st == 0 && out && *out) reg_track(parent, sub, *out);
    return st;
}
static LSTATUS WINAPI H_RegCreateKeyExA(HKEY parent, LPCSTR sub, DWORD res, LPSTR cls, DWORD opt, REGSAM sam, LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp)
{
    LSTATUS st = O_RegCreateKeyExA(parent, sub, res, cls, opt, sam, sa, out, disp);
    if (st == 0 && out && *out) {
        wchar_t wsub[520] = {0};
        if (sub) MultiByteToWideChar(CP_UTF8, 0, sub, -1, wsub, 520);
        reg_track(parent, wsub, *out);
    }
    return st;
}
static LSTATUS WINAPI H_RegQueryValueExW(HKEY h, LPCWSTR name, LPDWORD res, LPDWORD type, LPBYTE data, LPDWORD cbData)
{
    int act = ask_decide("RegQueryValueExW", "registry");
    DWORD cbIn = cbData ? *cbData : 0;
    LSTATUS st = O_RegQueryValueExW(h, name, res, type, data, cbData);
    if (st == 0 && act != 1 && spoof_reg()) {
        if (act == 2 && data && cbData) { memset(data, 0, cbIn); *cbData = 0; log_hit("registry", "RegQueryValueExW DENY"); return st; }
        wchar_t path[520];
        if (reg_path_of(h, path, 520) && data && cbData) {
            if (cbData) *cbData = cbIn;
            int r = pg_rewrite_value_w(path, name ? name : L"", type, data, cbData, 0);
            if (r == -1) st = ERROR_MORE_DATA;
            else if (r == 1) log_hit("registry", "RegQueryValueExW");
        }
    }
    return st;
}
static LSTATUS WINAPI H_RegQueryValueExA(HKEY h, LPCSTR name, LPDWORD res, LPDWORD type, LPBYTE data, LPDWORD cbData)
{
    int act = ask_decide("RegQueryValueExA", "registry");
    DWORD cbIn = cbData ? *cbData : 0;
    LSTATUS st = O_RegQueryValueExA(h, name, res, type, data, cbData);
    if (st == 0 && act != 1 && spoof_reg()) {
        if (act == 2 && data && cbData) { memset(data, 0, cbIn); *cbData = 0; log_hit("registry", "RegQueryValueExA DENY"); return st; }
        wchar_t path[520], wname[128] = {0};
        if (reg_path_of(h, path, 520) && data && cbData) {
            if (name) MultiByteToWideChar(CP_UTF8, 0, name, -1, wname, 128);
            if (cbData) *cbData = cbIn;
            int r = pg_rewrite_value_w(path, wname, type, data, cbData, 1);
            if (r == -1) st = ERROR_MORE_DATA;
            else if (r == 1) log_hit("registry", "RegQueryValueExA");
        }
    }
    return st;
}
static LSTATUS WINAPI H_RegGetValueW(HKEY h, LPCWSTR sub, LPCWSTR val, DWORD flags2, LPDWORD type, PVOID data, LPDWORD cbData)
{
    int act = ask_decide("RegGetValueW", "registry");
    DWORD cbIn = cbData ? *cbData : 0;
    LSTATUS st = O_RegGetValueW(h, sub, val, flags2, type, data, cbData);
    if (st == 0 && act != 1 && spoof_reg() && data && cbData) {
        if (act == 2 && data && cbData) { memset(data, 0, cbIn); *cbData = 0; log_hit("registry", "RegGetValueW DENY"); return st; }
        wchar_t path[520];
        if (reg_path_of(h, path, 520)) {
            wchar_t full[520];
            if (sub && *sub) { wcsncpy(full, path, 519); full[519]=0;
                size_t l = wcslen(full);
                _snwprintf(full + l, 520 - l, L"\\%s", sub);
                full[519] = 0;
            } else { wcsncpy(full, path, 519); full[519] = 0; }
            *cbData = cbIn;
            int r = pg_rewrite_value_w(full, val ? val : L"", type, (BYTE*)data, cbData, 0);
            if (r == -1) st = ERROR_MORE_DATA;
            else if (r == 1) log_hit("registry", "RegGetValueW");
        }
    }
    return st;
}
static LSTATUS WINAPI H_RegGetValueA(HKEY h, LPCSTR sub, LPCSTR val, DWORD flags2, LPDWORD type, PVOID data, LPDWORD cbData)
{
    int act = ask_decide("RegGetValueA", "registry");
    DWORD cbIn = cbData ? *cbData : 0;
    LSTATUS st = O_RegGetValueA(h, sub, val, flags2, type, data, cbData);
    if (st == 0 && act != 1 && spoof_reg() && data && cbData) {
        if (act == 2 && data && cbData) { memset(data, 0, cbIn); *cbData = 0; log_hit("registry", "RegGetValueA DENY"); return st; }
        wchar_t path[520] = {0}, wsub[520] = {0}, wval[128] = {0};
        reg_path_of(h, path, 520);
        if (sub) MultiByteToWideChar(CP_UTF8, 0, sub, -1, wsub, 520);
        if (val) MultiByteToWideChar(CP_UTF8, 0, val, -1, wval, 128);
        wchar_t full[520];
        if (wsub[0]) { _snwprintf(full, 520, L"%s\\%s", path, wsub); full[519]=0; }
        else { wcsncpy(full, path, 519); full[519]=0; }
        *cbData = cbIn;
        int r = pg_rewrite_value_w(full, wval, type, (BYTE*)data, cbData, 1);
        if (r == -1) st = ERROR_MORE_DATA;
        else if (r == 1) log_hit("registry", "RegGetValueA");
    }
    return st;
}
static LSTATUS WINAPI H_RegCloseKey(HKEY h)
{
    reg_untrack(h);
    return O_RegCloseKey(h);
}

/* ---------- 网络 ---------- */
static DWORD WINAPI H_GetExtendedTcpTable(PVOID tab, PDWORD size, BOOL ord, ULONG af, int cls, ULONG res)
{
    int act = ask_decide("GetExtendedTcpTable", "network");
    DWORD r = O_GetExtendedTcpTable(tab, size, ord, af, cls, res);
    if (r == 0 && (spoof_nettable() || act == 2) && act != 1 && tab && size && *size >= 4) {
        *(DWORD*)tab = 0;
        log_hit("network", "GetExtendedTcpTable");
    }
    return r;
}
static DWORD WINAPI H_GetExtendedUdpTable(PVOID tab, PDWORD size, BOOL ord, ULONG af, int cls, ULONG res)
{
    DWORD r = O_GetExtendedUdpTable(tab, size, ord, af, cls, res);
    if (r == 0 && spoof_nettable() && tab && size && *size >= 4) {
        *(DWORD*)tab = 0;
        log_hit("network", "GetExtendedUdpTable");
    }
    return r;
}
static ULONG WINAPI H_GetAdaptersAddresses(ULONG fam, ULONG flags2, PVOID res, PIP_ADAPTER_ADDRESSES aa, PULONG size)
{
    ULONG r = O_GetAdaptersAddresses(fam, flags2, res, aa, size);
    if (r == 0 && spoof_identity() && aa) {
        const char* mac = NULL;
        (void)mac;
        int idx = 0;
        unsigned char b5 = 0x5F;
        for (PIP_ADAPTER_ADDRESSES p = aa; p; p = p->Next) {
            if (p->PhysicalAddressLength >= 6) {
                p->PhysicalAddress[0] = 0x0A;
                p->PhysicalAddress[1] = 0x1B;
                p->PhysicalAddress[2] = 0x2C;
                p->PhysicalAddress[3] = 0x3D;
                p->PhysicalAddress[4] = 0x4E;
                p->PhysicalAddress[5] = b5;
                p->PhysicalAddressLength = 6;
                b5 = (unsigned char)(b5 + 1);
                ++idx;
            }
        }
        if (idx) log_hit("network", "GetAdaptersAddresses");
    }
    return r;
}

/* ---------- 用户操作 ---------- */
static HHOOK WINAPI H_SetWindowsHookExW(int id, HOOKPROC proc, HINSTANCE mod, DWORD tid)
{
    if (spoof_userops()) { log_hit("userops", "SetWindowsHookExW"); SetLastError(ERROR_ACCESS_DENIED); return NULL; }
    return O_SetWindowsHookExW(id, proc, mod, tid);
}
static HHOOK WINAPI H_SetWindowsHookExA(int id, HOOKPROC proc, HINSTANCE mod, DWORD tid)
{
    if (spoof_userops()) { log_hit("userops", "SetWindowsHookExA"); SetLastError(ERROR_ACCESS_DENIED); return NULL; }
    return O_SetWindowsHookExA(id, proc, mod, tid);
}
static SHORT WINAPI H_GetAsyncKeyState(int k) { if (spoof_userops()) { log_hit("userops", "GetAsyncKeyState"); return 0; } return O_GetAsyncKeyState(k); }
static SHORT WINAPI H_GetKeyState(int k)      { if (spoof_userops()) { log_hit("userops", "GetKeyState"); return 0; } return O_GetKeyState(k); }
static BOOL WINAPI H_GetKeyboardState(PBYTE st)
{
    if (spoof_userops() && st) { memset(st, 0, 256); log_hit("userops", "GetKeyboardState"); return TRUE; }
    return O_GetKeyboardState(st);
}
static HANDLE WINAPI H_GetClipboardData(UINT fmt)
{
    int act = ask_decide("GetClipboardData", "userops");
    if (act == 2) { log_hit("userops", "GetClipboardData DENY"); return NULL; }
    if (act == 1) return O_GetClipboardData(fmt);
    if (spoof_userops()) { log_hit("userops", "GetClipboardData"); return NULL; }
    return O_GetClipboardData(fmt);
}
static HWND WINAPI H_GetForegroundWindow(void)
{
    int act = ask_decide("GetForegroundWindow", "userops");
    if (act == 1) return O_GetForegroundWindow();
    if (spoof_userops() || act == 2) { log_hit("userops", "GetForegroundWindow"); return NULL; }
    return O_GetForegroundWindow();
}
static int WINAPI H_GetWindowTextW(HWND h, LPWSTR buf, int maxc)
{
    if (spoof_userops() && buf && maxc > 0) { buf[0] = 0; log_hit("userops", "GetWindowTextW"); return 0; }
    return O_GetWindowTextW(h, buf, maxc);
}
static int WINAPI H_GetSystemMetrics(int idx)
{
    int v = O_GetSystemMetrics(idx);
    if (spoof_userops() && idx == SM_REMOTESESSION) { log_hit("userops", "GetSystemMetrics(Remote)"); return 0; }
    return v;
}
static BOOL WINAPI H_GetLastInputInfo(void* pli)
{
    BOOL ok = O_GetLastInputInfo(pli);
    if (ok && spoof_userops() && pli) {
        PLASTINPUTINFO li = (PLASTINPUTINFO)pli;
        if (li->cbSize >= sizeof(*li)) {
            li->dwTime = (DWORD)(H_GetTickCount64() & 0xFFFFFFFF);
            log_hit("userops", "GetLastInputInfo");
        }
    }
    return ok;
}
static ULONGLONG WINAPI H_GetTickCount64(void)
{
    ULONGLONG fake = (ULONGLONG)CFGI(L"misc.uptime_ms", 7200000);
    return fake + (O_GetTickCount64() - g_initTick);
}

/* ---------- WMI 断路 / 固件 ---------- */
static const BYTE CLSID_WbemLocator_BYTES[16] = {
    0x11,0xF8,0x90,0x45, 0x3A,0x1D, 0xD0,0x11, 0x89,0x1F,0x00,0xAA,0x00,0x4B,0x2E,0x24
};
static const BYTE CLSID_WbemAdminLocator_BYTES[16] = {
    0x12,0xF8,0x90,0x45, 0x3A,0x1D, 0xD0,0x11, 0x89,0x1F,0x00,0xAA,0x00,0x4B,0x2E,0x24
};
static BOOL is_wbem_locator(REFCLSID id)
{
    return memcmp((const void*)id, CLSID_WbemLocator_BYTES, 16) == 0 ||
           memcmp((const void*)id, CLSID_WbemAdminLocator_BYTES, 16) == 0;
}
static HRESULT WINAPI H_CoCreateInstance(REFCLSID cls, LPUNKNOWN outer, DWORD ctx, REFIID iid, PVOID* out)
{
    if (spoof_wmi() && is_wbem_locator(cls)) { log_hit("wmi", "CoCreateInstance(WbemLocator)"); return REGDB_E_CLASSNOTREG; }
    return O_CoCreateInstance(cls, outer, ctx, iid, out);
}
static HRESULT WINAPI H_CoCreateInstanceEx(REFCLSID cls, LPUNKNOWN outer, DWORD ctx, void* srv, DWORD cnt, void* mq)
{
    if (spoof_wmi() && is_wbem_locator(cls)) { log_hit("wmi", "CoCreateInstanceEx(WbemLocator)"); return REGDB_E_CLASSNOTREG; }
    return O_CoCreateInstanceEx(cls, outer, ctx, srv, cnt, mq);
}

/* ---------- 反探测:自身模块隐藏 ---------- */
static BOOL WINAPI H_Module32FirstW(HANDLE h, LPMODULEENTRY32W me)
{
    BOOL ok = O_Module32FirstW(h, me);
    while (ok && hide_module() && me && me->hModule == g_self) ok = O_Module32NextW(h, me);
    if (ok && hide_module()) log_hit("anti", "Module32FirstW");
    return ok;
}
static BOOL WINAPI H_Module32NextW(HANDLE h, LPMODULEENTRY32W me)
{
    BOOL ok = O_Module32NextW(h, me);
    while (ok && hide_module() && me && me->hModule == g_self) ok = O_Module32NextW(h, me);
    return ok;
}
static BOOL WINAPI H_Module32First(HANDLE h, LPMODULEENTRY32 me)
{
    BOOL ok = O_Module32First(h, me);
    while (ok && hide_module() && me && me->hModule == g_self) ok = O_Module32Next(h, me);
    if (ok && hide_module()) log_hit("anti", "Module32First");
    return ok;
}
static BOOL WINAPI H_Module32Next(HANDLE h, LPMODULEENTRY32 me)
{
    BOOL ok = O_Module32Next(h, me);
    while (ok && hide_module() && me && me->hModule == g_self) ok = O_Module32Next(h, me);
    return ok;
}
static BOOL WINAPI H_EnumProcessModules(HANDLE hProc, HMODULE* mods, DWORD cb, LPDWORD needed)
{
    BOOL ok = O_EnumProcessModules(hProc, mods, cb, needed);
    if (ok && hide_module() && hProc == GetCurrentProcess() && mods && needed) {
        DWORD n = *needed / sizeof(HMODULE), w = 0;
        for (DWORD i = 0; i < n; ++i)
            if (mods[i] != g_self) mods[w++] = mods[i];
        *needed = w * sizeof(HMODULE);
        log_hit("anti", "EnumProcessModules");
    }
    return ok;
}

/* ---------- 进程枚举匿名化(wcprobe 缺口:路径全假 + 可虚构数量) ---------- */
static wchar_t g_procFakePath[MAX_PATH] = L"C:\\Windows\\System32\\svchost.exe";
typedef struct { HANDLE h; int made; } SNAPST;
static SNAPST g_snap[64]; static int g_snapN = 0; static CRITICAL_SECTION g_snapLock;

static void snap_reset(HANDLE h)
{
    EnterCriticalSection(&g_snapLock);
    int found = -1;
    for (int i = 0; i < g_snapN; ++i) if (g_snap[i].h == h) { found = i; break; }
    if (found < 0 && g_snapN < 64) { found = g_snapN++; g_snap[found].h = h; }
    if (found >= 0) g_snap[found].made = 0;
    LeaveCriticalSection(&g_snapLock);
}
static int snap_made(HANDLE h)   /* 已虚构条数,自增并返回 */
{
    int r = 0;
    EnterCriticalSection(&g_snapLock);
    for (int i = 0; i < g_snapN; ++i) if (g_snap[i].h == h) { r = ++g_snap[i].made; break; }
    LeaveCriticalSection(&g_snapLock);
    return r;
}
static int fake_pcount(void) { return CFGI(L"process.fakecount", 311); }
static void fake_pe32w(LPPROCESSENTRY32W pe, int idx)
{
    DWORD pid = (DWORD)(4000 + idx * 13);
    pe->cntUsage = 0; pe->th32ProcessID = pid; pe->th32DefaultHeapID = 0;
    pe->th32ModuleID = 0; pe->cntThreads = 4; pe->th32ParentProcessID = (pid > 13) ? pid - 13 : 4;
    pe->pcPriClassBase = 8; pe->dwFlags = 0;
    lstrcpynW(pe->szExeFile, g_procFakePath, MAX_PATH);
}
static void fake_pe32a(LPPROCESSENTRY32 pe, int idx)
{
    char a[MAX_PATH] = {0};
    WideCharToMultiByte(CP_UTF8, 0, g_procFakePath, -1, a, MAX_PATH, NULL, NULL);
    DWORD pid = (DWORD)(4000 + idx * 13);
    pe->cntUsage = 0; pe->th32ProcessID = pid; pe->th32DefaultHeapID = 0;
    pe->th32ModuleID = 0; pe->cntThreads = 4; pe->th32ParentProcessID = (pid > 13) ? pid - 13 : 4;
    pe->pcPriClassBase = 8; pe->dwFlags = 0;
    lstrcpynA(pe->szExeFile, a, MAX_PATH);
}
static BOOL WINAPI H_Process32FirstW(HANDLE h, LPPROCESSENTRY32W pe)
{
    int act = ask_decide("Process32FirstW", "process");
    BOOL ok = O_Process32FirstW(h, pe);
    if (act == 1 || !spoof_processes()) return ok;
    if (act == 2) { log_hit("process", "Process32FirstW DENY"); return FALSE; }
    snap_reset(h);
    if (ok && pe) { lstrcpynW(pe->szExeFile, g_procFakePath, MAX_PATH); log_hit("process", "Process32FirstW"); }
    if (!ok && pe && fake_pcount() > 0) { fake_pe32w(pe, 1); return TRUE; }
    return ok;
}
static BOOL WINAPI H_Process32NextW(HANDLE h, LPPROCESSENTRY32W pe)
{
    int act = ask_decide("Process32NextW", "process");
    BOOL ok = O_Process32NextW(h, pe);
    if (act == 1 || !spoof_processes()) return ok;
    if (act == 2) return FALSE;
    if (ok && pe) { lstrcpynW(pe->szExeFile, g_procFakePath, MAX_PATH); return TRUE; }
    if (!ok && pe) {
        int made = snap_made(h);
        if (made <= fake_pcount()) { fake_pe32w(pe, made); return TRUE; }
    }
    return ok;
}
static BOOL WINAPI H_Process32First(HANDLE h, LPPROCESSENTRY32 pe)
{
    int act = ask_decide("Process32First", "process");
    BOOL ok = O_Process32First(h, pe);
    if (act == 1 || !spoof_processes()) return ok;
    if (act == 2) { log_hit("process", "Process32First DENY"); return FALSE; }
    snap_reset(h);
    if (ok && pe) {
        char a[MAX_PATH] = {0};
        WideCharToMultiByte(CP_UTF8, 0, g_procFakePath, -1, a, MAX_PATH, NULL, NULL);
        lstrcpynA(pe->szExeFile, a, MAX_PATH);
        log_hit("process", "Process32First");
    }
    if (!ok && pe && fake_pcount() > 0) { fake_pe32a(pe, 1); return TRUE; }
    return ok;
}
static BOOL WINAPI H_Process32Next(HANDLE h, LPPROCESSENTRY32 pe)
{
    int act = ask_decide("Process32Next", "process");
    BOOL ok = O_Process32Next(h, pe);
    if (act == 1 || !spoof_processes()) return ok;
    if (act == 2) return FALSE;
    if (ok && pe) {
        char a[MAX_PATH] = {0};
        WideCharToMultiByte(CP_UTF8, 0, g_procFakePath, -1, a, MAX_PATH, NULL, NULL);
        lstrcpynA(pe->szExeFile, a, MAX_PATH);
        return TRUE;
    }
    if (!ok && pe) {
        int made = snap_made(h);
        if (made <= fake_pcount()) { fake_pe32a(pe, made); return TRUE; }
    }
    return ok;
}

/* ---------- WiFi 定位拦截(wlanapi;SSDI/BSSID 可米级定位) ---------- */
static void* wlan_fn(const char* name)
{
    static HMODULE m = NULL; static int tried = 0;
    if (!m && !tried) { tried = 1; m = LoadLibraryA("wlanapi.dll"); }
    return m ? (void*)GetProcAddress(m, name) : NULL;
}
static DWORD WINAPI H_WlanEnumInterfaces(HANDLE h, void* res, void* list)
{
    int act = ask_decide("WlanEnumInterfaces", "wifi");
    if (act != 1 && (spoof_nettable() || act == 2)) {
        if (list) *(void**)list = NULL;
        log_hit("wifi", "WlanEnumInterfaces");
        return 1062;   /* ERROR_SERVICE_NOT_ACTIVE:看起来就是 WLAN 服务没开 */
    }
    pfn_WlanEnumInterfaces f = (pfn_WlanEnumInterfaces)wlan_fn("WlanEnumInterfaces");
    return f ? f(h, res, list) : 1062;
}
static DWORD WINAPI H_WlanGetAvailableNetworkList(HANDLE h, const void* ifa, DWORD flags2, void* res, void* list)
{
    int act = ask_decide("WlanGetAvailableNetworkList", "wifi");
    if (act != 1 && (spoof_nettable() || act == 2)) {
        if (list) *(void**)list = NULL;
        log_hit("wifi", "WlanGetAvailableNetworkList");
        return 1062;
    }
    pfn_WlanGetAvailableNetworkList f = (pfn_WlanGetAvailableNetworkList)wlan_fn("WlanGetAvailableNetworkList");
    return f ? f(h, ifa, flags2, res, list) : 1062;
}
static DWORD WINAPI H_WlanGetNetworkBssList(HANDLE h, const void* ifa, const void* ssid, int type, DWORD flags2, int secure, void* res, void* list)
{
    int act = ask_decide("WlanGetNetworkBssList", "wifi");
    if (act != 1 && (spoof_nettable() || act == 2)) {
        if (list) *(void**)list = NULL;
        log_hit("wifi", "WlanGetNetworkBssList");
        return 1062;
    }
    pfn_WlanGetNetworkBssList f = (pfn_WlanGetNetworkBssList)wlan_fn("WlanGetNetworkBssList");
    return f ? f(h, ifa, ssid, type, flags2, secure, res, list) : 1062;
}
/* NetAPI 工作站信息(机器名/域)惰性钩子 */
static DWORD WINAPI H_NetWkstaGetInfo(wchar_t* server, int level, BYTE** buf)
{
    if (!O_NetWkstaGetInfo) {
        HMODULE m = LoadLibraryA("netapi32.dll");
        if (!m) return ERROR_NOT_SUPPORTED;
        O_NetWkstaGetInfo = (pfn_NetWkstaGetInfo)(void*)GetProcAddress(m, "NetWkstaGetInfo");
        if (!O_NetWkstaGetInfo) return ERROR_NOT_SUPPORTED;
    }
    DWORD r = O_NetWkstaGetInfo(server, level, buf);
    if (r == 0 && spoof_identity() && buf && *buf && level == 100) {
        /* WKSTA_INFO_100: platform_id@0, computername@8, langroup@16 (wchar_t*) */
        const wchar_t* cn = CFGW(L"identity.computer", L"HUAWEI-PC");
        const wchar_t* dm = CFGW(L"identity.domain", L"HUAWEI-PC");
        static wchar_t cnbuf[128], dmbuf[128];
        wcsncpy(cnbuf, cn, 127); cnbuf[127] = 0;
        wcsncpy(dmbuf, dm, 127); dmbuf[127] = 0;
        wchar_t* pcn = *(wchar_t**)(*buf + 8);
        wchar_t* plg = *(wchar_t**)(*buf + 16);
        if (pcn && (wcslen(pcn) >= wcslen(cn) || pcn != cnbuf)) { if (wcslen(pcn) >= wcslen(cn)) wcscpy(pcn, cn); else *(wchar_t**)(*buf + 8) = cnbuf; }
        if (plg && wcslen(plg) >= wcslen(dm)) { wcscpy(plg, dm); } else if (plg) { *(wchar_t**)(*buf + 16) = dmbuf; }
        log_hit("identity", "NetWkstaGetInfo");
    }
    return r;
}

/* ---------- P2:NtQueryInformationProcess inline hook(命令行/进程名) ---------- */
typedef struct _PG_UNI { USHORT Length; USHORT MaximumLength; DWORD pad; wchar_t* Buffer; } PG_UNI;
typedef LONG (WINAPI *pfn_NtQIP)(HANDLE, ULONG, void*, ULONG, ULONG*);
static wchar_t g_procFakeCmd[512] = L"\"C:\\Windows\\System32\\svchost.exe\" -k netsvcs";
static BYTE* g_nqipTramp = NULL;
static pfn_NtQIP O_NtQIP_tramp = NULL;
static int g_nqipActive = 0;
static LONG WINAPI H_NtQIP(HANDLE proc, ULONG cls, void* buf, ULONG len, ULONG* retLen);
static int install_nqip_hook(void);

static LONG WINAPI H_NtQIP(HANDLE proc, ULONG cls, void* buf, ULONG len, ULONG* retLen)
{
    LONG r = O_NtQIP_tramp(proc, cls, buf, len, retLen);
    if (r != 0 || !spoof_processes() || !buf) return r;
    if (cls == 60 && retLen && *retLen >= 16) {   /* ProcessCommandLineInformation */
        PG_UNI* us = (PG_UNI*)buf;
        SIZE_T fl = wcslen(g_procFakeCmd) * 2;
        if (us->Buffer && us->MaximumLength >= fl + 2) {
            memcpy(us->Buffer, g_procFakeCmd, fl); us->Buffer[fl / 2] = 0; us->Length = (USHORT)fl;
        } else if (us->Buffer && us->MaximumLength >= 2) { us->Buffer[0] = 0; us->Length = 0; }
        log_hit("process", "NtQIP CommandLine");
    } else if ((cls == 5 || cls == 34 || cls == 57) && retLen && *retLen > 0x40) {
        /* SystemProcessInformation* 链表:ImageName @ +0x38 匿名化 */
        BYTE* e = (BYTE*)buf;
        for (int guard = 0; e && guard < 2048; ++guard) {
            ULONG capEnd = (ULONG)(retLen ? *retLen : len);
            if (capEnd && (SIZE_T)((BYTE*)e - (BYTE*)buf) + 0x40 > capEnd) break;
            ULONG next = *(ULONG*)e;
            PG_UNI* nm = (PG_UNI*)(e + 0x38);
            if (nm->Buffer && nm->MaximumLength >= 24) {
                memcpy(nm->Buffer, L"svchost.exe", 11 * 2);
                nm->Buffer[11] = 0;
                nm->Length = 11 * 2;
            }
            if (!next) break;
            if ((SIZE_T)((BYTE*)e - (BYTE*)buf) + next > capEnd) break;
            e += next;
        }
        log_hit("process", "NtQIP SystemProcessList");
    }
    return r;
}

static BYTE* alloc_exec_page_near(SIZE_T need, void* nearTarget);   /* 前向:定义在导出 hook 引擎块 */

static int install_syscall_hook(const char* fn, void* detour, BYTE* trampOutIgnored, void** trampFn)
{
    (void)trampOutIgnored;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return 0;
    FARPROC f = (FARPROC)GetProcAddress(nt, fn);
    if (!f) return 0;
    BYTE* p = (BYTE*)f;
    /* syscall stub 固定模式:4C 8B D1 | B8 <ssn> | F6 04 25 08 03 FE 7F 01 | 75 03 | 0F 05 | C3 = 21B */
    SIZE_T stubLen = 0;
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8 &&
        p[10] == 0x25 && p[17] == 0x0F && p[18] == 0x05)
        stubLen = 21;
    else {
        for (SIZE_T i = 0; i < 32; ++i) if (p[i] == 0xC3) { stubLen = i + 1; break; }  /* 保守回退 */
        if (stubLen < 14) return 0;
    }
    if (stubLen + 14 > 64) return 0;
    BYTE* tramp = alloc_exec_page_near(64, p);
    if (!tramp) return 0;
    memcpy(tramp, p, stubLen);
    BYTE* back = tramp + stubLen;
    back[0] = 0xFF; back[1] = 0x25; *(DWORD*)(back + 2) = 0;
    *(ULONGLONG*)(back + 6) = (ULONGLONG)(p + stubLen);
    *trampFn = tramp;
    {   /* 跳板页转 RX(W^X:先 RW 写入,再可执行) */
        DWORD tp = 0;
        if (!VirtualProtect(tramp, 4096, PAGE_EXECUTE_READ, &tp)) return 0;
    }
    BYTE jmp[14];
    jmp[0] = 0xFF; jmp[1] = 0x25; *(DWORD*)(jmp + 2) = 0;
    *(ULONGLONG*)(jmp + 6) = (ULONGLONG)detour;
    DWORD oldp = 0;
    if (!VirtualProtect(p, 32, PAGE_EXECUTE_READWRITE, &oldp)) return 0;
    memcpy(p, jmp, 14);
    VirtualProtect(p, 32, oldp, &oldp);
    FlushInstructionCache(GetCurrentProcess(), p, 32);
    return 1;
}

typedef LONG (WINAPI *pfn_NtQSI)(ULONG, void*, ULONG, ULONG*);
static BYTE* g_nqsiTramp = NULL;
static pfn_NtQSI O_NtQSI_tramp = NULL;

static LONG WINAPI H_NtQSI(ULONG cls, void* buf, ULONG len, ULONG* retLen)
{
    LONG r = O_NtQSI_tramp(cls, buf, len, retLen);
    if (r != 0 || !spoof_processes() || !buf) return r;
    if ((cls == 5 || cls == 34 || cls == 57) && retLen && *retLen > 0x40) {
        BYTE* e = (BYTE*)buf;
        for (int guard = 0; e && guard < 2048; ++guard) {
            ULONG capEnd = (ULONG)(retLen ? *retLen : len);
            if (capEnd && (SIZE_T)((BYTE*)e - (BYTE*)buf) + 0x40 > capEnd) break;
            ULONG next = *(ULONG*)e;
            PG_UNI* nm = (PG_UNI*)(e + 0x38);
            if (nm->Buffer && nm->MaximumLength >= 24) {
                memcpy(nm->Buffer, L"svchost.exe", 11 * 2);
                nm->Buffer[11] = 0;
                nm->Length = 11 * 2;
            }
            if (!next) break;
            if ((SIZE_T)((BYTE*)e - (BYTE*)buf) + next > capEnd) break;
            e += next;
        }
        log_hit("process", "NtQSI SystemProcessList");
    }
    return r;
}

static int install_nqip_hook(void)
{
    if (g_nqipActive) return 1;
    if (!install_syscall_hook("NtQueryInformationProcess", (void*)H_NtQIP, NULL, (void**)&O_NtQIP_tramp)) return 0;
    g_nqipActive = 1;
    log_hit("process", "NtQIP hook installed");
    if (install_syscall_hook("NtQuerySystemInformation", (void*)H_NtQSI, NULL, (void**)&O_NtQSI_tramp))
        log_hit("process", "NtQSI hook installed");
    return 1;
}

/* ---------- P3:注册表枚举假清单(Uninstall / RecentDocs) ---------- */
static int is_fakelist_path(HKEY h)
{
    wchar_t path[520];
    if (!reg_path_of(h, path, 520)) return 0;
    return (stristr_w(path, L"\\uninstall") || stristr_w(path, L"\\recentdocs")) ? 1 : 0;
}
static LSTATUS WINAPI H_RegEnumKeyExW(HKEY h, DWORD idx, LPWSTR name, LPDWORD nlen, LPDWORD res, LPWSTR cls, LPDWORD clen, PFILETIME ft)
{
    int act = ask_decide("RegEnumKeyExW", "registry");
    LSTATUS st = O_RegEnumKeyExW(h, idx, name, nlen, res, cls, clen, ft);
    if (act == 2) return ERROR_NO_MORE_ITEMS;
    if (st == 0 && act != 1 && spoof_reg() && name && nlen && is_fakelist_path(h)) {
        int fake = CFGI(L"registry.fakelist", 40);
        if ((int)idx >= fake) return ERROR_NO_MORE_ITEMS;
        DWORD cap = *nlen ? *nlen : 1;
        _snwprintf(name, cap - 1, L"PermsGuardItem%03lu", (unsigned long)idx);
        name[cap - 1] = 0;
        *nlen = (DWORD)wcslen(name);
        if (res) *res = 0;
        if (cls && clen && *clen >= 2) { cls[0] = 0; *clen = 0; }
        if (ft) memset(ft, 0, sizeof(*ft));
        log_hit("registry", "RegEnumKeyExW fakelist");
    }
    return st;
}
static LSTATUS WINAPI H_RegEnumKeyExA(HKEY h, DWORD idx, LPSTR name, LPDWORD nlen, LPDWORD res, LPSTR cls, LPDWORD clen, PFILETIME ft)
{
    int act = ask_decide("RegEnumKeyExA", "registry");
    LSTATUS st = O_RegEnumKeyExA(h, idx, name, nlen, res, cls, clen, ft);
    if (act == 2) return ERROR_NO_MORE_ITEMS;
    if (st == 0 && act != 1 && spoof_reg() && name && nlen && is_fakelist_path(h)) {
        int fake = CFGI(L"registry.fakelist", 40);
        if ((int)idx >= fake) return ERROR_NO_MORE_ITEMS;
        DWORD cap = *nlen ? *nlen : 1;
        _snprintf(name, cap - 1, "PermsGuardItem%03lu", (unsigned long)idx);
        name[cap - 1] = 0;
        *nlen = (DWORD)strlen(name);
        if (res) *res = 0;
        if (cls && clen && *clen >= 2) { cls[0] = 0; *clen = 0; }
        if (ft) memset(ft, 0, sizeof(*ft));
        log_hit("registry", "RegEnumKeyExA fakelist");
    }
    return st;
}
static LSTATUS WINAPI H_RegEnumKeyW(HKEY h, DWORD idx, LPWSTR name, LPDWORD nlen)
{
    int act = ask_decide("RegEnumKeyW", "registry");
    LSTATUS st = O_RegEnumKeyW(h, idx, name, nlen);
    if (act == 2) return ERROR_NO_MORE_ITEMS;
    if (st == 0 && act != 1 && spoof_reg() && name && nlen && is_fakelist_path(h)) {
        int fake = CFGI(L"registry.fakelist", 40);
        if ((int)idx >= fake) return ERROR_NO_MORE_ITEMS;
        DWORD cap = *nlen ? *nlen : 1;
        _snwprintf(name, cap - 1, L"PermsGuardItem%03lu", (unsigned long)idx);
        name[cap - 1] = 0;
        *nlen = (DWORD)wcslen(name);
        log_hit("registry", "RegEnumKeyW fakelist");
    }
    return st;
}
static LSTATUS WINAPI H_RegEnumKeyA(HKEY h, DWORD idx, LPSTR name, LPDWORD nlen)
{
    int act = ask_decide("RegEnumKeyA", "registry");
    LSTATUS st = O_RegEnumKeyA(h, idx, name, nlen);
    if (act == 2) return ERROR_NO_MORE_ITEMS;
    if (st == 0 && act != 1 && spoof_reg() && name && nlen && is_fakelist_path(h)) {
        int fake = CFGI(L"registry.fakelist", 40);
        if ((int)idx >= fake) return ERROR_NO_MORE_ITEMS;
        DWORD cap = *nlen ? *nlen : 1;
        _snprintf(name, cap - 1, "PermsGuardItem%03lu", (unsigned long)idx);
        name[cap - 1] = 0;
        *nlen = (DWORD)strlen(name);
        log_hit("registry", "RegEnumKeyA fakelist");
    }
    return st;
}
static LSTATUS WINAPI H_RegEnumValueW(HKEY h, DWORD idx, LPWSTR vname, LPDWORD vnlen, LPDWORD res, LPDWORD type, LPBYTE data, LPDWORD cb)
{
    int act = ask_decide("RegEnumValueW", "registry");
    LSTATUS st = O_RegEnumValueW(h, idx, vname, vnlen, res, type, data, cb);
    if (act == 2) return ERROR_NO_MORE_ITEMS;
    if (st == 0 && act != 1 && spoof_reg() && vname && vnlen && is_fakelist_path(h)) {
        int fake = CFGI(L"registry.fakelist", 40);
        if ((int)idx >= fake) return ERROR_NO_MORE_ITEMS;
        DWORD cap = *vnlen ? *vnlen : 1;
        _snwprintf(vname, cap - 1, L"Item%03lu", (unsigned long)idx);
        vname[cap - 1] = 0;
        *vnlen = (DWORD)wcslen(vname);
        if (type) *type = REG_SZ;
        if (data && cb && *cb >= 2) { data[0] = 0; data[1] = 0; *cb = 2; }
        log_hit("registry", "RegEnumValueW fakelist");
    }
    return st;
}
static LSTATUS WINAPI H_RegEnumValueA(HKEY h, DWORD idx, LPSTR vname, LPDWORD vnlen, LPDWORD res, LPDWORD type, LPBYTE data, LPDWORD cb)
{
    int act = ask_decide("RegEnumValueA", "registry");
    LSTATUS st = O_RegEnumValueA(h, idx, vname, vnlen, res, type, data, cb);
    if (act == 2) return ERROR_NO_MORE_ITEMS;
    if (st == 0 && act != 1 && spoof_reg() && vname && vnlen && is_fakelist_path(h)) {
        int fake = CFGI(L"registry.fakelist", 40);
        if ((int)idx >= fake) return ERROR_NO_MORE_ITEMS;
        DWORD cap = *vnlen ? *vnlen : 1;
        _snprintf(vname, cap - 1, "Item%03lu", (unsigned long)idx);
        vname[cap - 1] = 0;
        *vnlen = (DWORD)strlen(vname);
        if (type) *type = REG_SZ;
        if (data && cb && *cb >= 1) { data[0] = 0; *cb = 1; }
        log_hit("registry", "RegEnumValueA fakelist");
    }
    return st;
}

/* ---------- P4:DNS 解析审计(仅审计,不阻断上网) ---------- */
static int WINAPI H_getaddrinfo(const char* node, const char* svc, void* hints, void* out)
{
    if (node && spoof_nettable()) {
        char tag[96] = {0};
        _snprintf(tag, sizeof(tag) - 1, "getaddrinfo:%s", node);
        log_hit("dns", tag);
    }
    return O_getaddrinfo(node, svc, hints, out);
}
static int WINAPI H_GetAddrInfoW(const wchar_t* node, const wchar_t* svc, void* hints, void* out)
{
    if (node && spoof_nettable()) {
        char a[80] = {0}, tag[96] = {0};
        WideCharToMultiByte(CP_UTF8, 0, node, -1, a, 80, NULL, NULL);
        _snprintf(tag, sizeof(tag) - 1, "GetAddrInfoW:%s", a);
        log_hit("dns", tag);
    }
    return O_GetAddrInfoW(node, svc, hints, out);
}
/* ---------- 导出级 inline hook(受限 LDE + 独立可执行页,W^X) ---------- */
/* 跳板必须落在目标 ±2GB 内:RIP 相对/rel32 重定位的 disp32 窗口有限。
 * 每个跳板独占一页:分配时 RW 供写入,调用方写完后转 EXEC_READ。 */
static BYTE* alloc_exec_page_near(SIZE_T need, void* nearTarget)
{
    if (need > 4096 || !nearTarget) return NULL;
    BYTE* base = (BYTE*)((ULONGLONG)nearTarget & ~0xFFFFULL);   /* 64K 对齐 */
    for (SIZE_T d = 0x100000; d <= 0x70000000ULL; d += 0x100000) {
        BYTE* pg = (BYTE*)VirtualAlloc(base + d, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pg) return pg;
        pg = (BYTE*)VirtualAlloc(base - d, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pg) return pg;
    }
    return NULL;   /* 找不到近页就放弃(安全),不落远处 */
}

/* 受限长度解码:仅支持目标导出实测用到的指令形态;返回长度,-1=不支持。
 * relOff/relKind:需重定位的 disp32 在指令内偏移;1=RIP 相对,2=rel32。 */
static int lde_len(const BYTE* p, int remain, int* relOff, int* relKind)
{
    *relOff = -1; *relKind = 0;
    int i = 0;
    for (;;) {
        if (i >= remain) return -1;
        BYTE b = p[i];
        if (b == 0x66 || b == 0x67 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x3E ||
            b == 0x26 || b == 0x36 || b == 0x64 || b == 0x65) { i++; continue; }
        if (b >= 0x40 && b <= 0x4F) { i++; continue; }
        break;
    }
    if (i >= remain) return -1;
    BYTE op = p[i];
    if (op == 0x0F) {
        if (i + 1 >= remain) return -1;
        BYTE o2 = p[i + 1];
        if (o2 >= 0x80 && o2 <= 0x8F) { *relOff = i + 2; *relKind = 2; return i + 6; }
        if (o2 == 0x05 || o2 == 0x34) return i + 2;
        if (o2 == 0x1F) {
            if (i + 2 >= remain) return -1;
            BYTE m = p[i + 2]; int mod = m >> 6, rm = m & 7; int len = i + 3;
            if (mod == 0 && rm == 5) { *relOff = i + 3; *relKind = 1; return len + 4; }
            if (mod == 1) len += 1; else if (mod == 2) len += 4;
            if (rm == 4 && mod != 3) len += 1;
            return len;
        }
        return -1;
    }
    if (op == 0xE8 || op == 0xE9) { *relOff = i + 1; *relKind = 2; return i + 5; }
    if (op == 0xEB || (op >= 0x70 && op <= 0x7F)) return i + 2;
    if (op == 0xC3 || op == 0x90 || op == 0xCC || op == 0xC9 || op == 0x9C || op == 0x9D ||
        op == 0xF8 || op == 0xF9 || op == 0xFC || op == 0xFD) return i + 1;
    if ((op & 0xF0) == 0x50) return i + 1;
    if (op == 0x68) return i + 5;
    if (op == 0x6A) return i + 2;
    if (op == 0x3D) return i + 5;
    if (op >= 0xB8 && op <= 0xBF) return i + 5;
    if (op == 0x89 || op == 0x8B || op == 0x8D || op == 0x85 || op == 0x33 || op == 0x3B ||
        op == 0x39 || op == 0x63 || op == 0x01 || op == 0x29 || op == 0x31 || op == 0x03 ||
        op == 0x2B || op == 0x13 || op == 0x23 || op == 0x8A || op == 0x88 || op == 0x84 ||
        op == 0x86 || op == 0x87 || op == 0xD1 || op == 0xD3) {
        if (i + 1 >= remain) return -1;
        BYTE m = p[i + 1]; int mod = m >> 6, rm = m & 7; int len = i + 2;
        if (mod == 0 && rm == 5) { *relOff = len; *relKind = 1; return len + 4; }
        if (mod == 1) len += 1; else if (mod == 2) len += 4;
        if (rm == 4 && mod != 3) {
            if (len >= remain) return -1;
            BYTE s = p[len]; len += 1;
            if ((s & 7) == 5 && mod == 0) len += 4;
        }
        return len;
    }
    if (op == 0x83 || op == 0x81 || op == 0xC6 || op == 0xC7 || op == 0xC1 || op == 0x69 || op == 0x6B) {
        if (i + 1 >= remain) return -1;
        BYTE m = p[i + 1]; int mod = m >> 6, rm = m & 7; int len = i + 2;
        if (mod == 0 && rm == 5) { *relOff = len; *relKind = 1; len += 4; }
        else {
            if (mod == 1) len += 1; else if (mod == 2) len += 4;
            if (rm == 4 && mod != 3) {
                if (len >= remain) return -1;
                BYTE s = p[len]; len += 1;
                if ((s & 7) == 5 && mod == 0) len += 4;
            }
        }
        len += (op == 0x83 || op == 0xC6 || op == 0x6B) ? 1 : 4;
        return len;
    }
    return -1;
}

static int install_export_hook(BYTE* target, void* detour, BYTE** trampOut)
{
    if (!target || !detour || !trampOut) return 0;
    BYTE* tramp = alloc_exec_page_near(64, target);
    if (!tramp) return 0;
    int off = 0, ins = 0;
    while (off < 14 && ins < 12) {
        int relOff, relKind;
        int len = lde_len(target + off, 32, &relOff, &relKind);
        if (len <= 0 || off + len > 32 || off + len + 14 > 64) return 0;
        memcpy(tramp + off, target + off, len);
        if (relKind == 1 || relKind == 2) {
            *(INT32*)(tramp + off + relOff) += (INT32)((ULONGLONG)target - (ULONGLONG)tramp);
        }
        off += len;
        ins++;
    }
    if (off < 14) return 0;
    BYTE* back = tramp + off;
    back[0] = 0xFF; back[1] = 0x25; *(DWORD*)(back + 2) = 0;
    *(ULONGLONG*)(back + 6) = (ULONGLONG)(target + off);
    DWORD oldp = 0;
    if (!VirtualProtect(tramp, 4096, PAGE_EXECUTE_READ, &oldp)) return 0;
    BYTE jmp[14];
    jmp[0] = 0xFF; jmp[1] = 0x25; *(DWORD*)(jmp + 2) = 0;
    *(ULONGLONG*)(jmp + 6) = (ULONGLONG)detour;
    if (!VirtualProtect(target, 32, PAGE_EXECUTE_READWRITE, &oldp)) return 0;
    memcpy(target, jmp, 14);
    VirtualProtect(target, 32, oldp, &oldp);
    FlushInstructionCache(GetCurrentProcess(), target, 32);
    *trampOut = tramp;
    return 1;
}

typedef struct { const char* mod; const char* fn; void* detour; void** orig; int done; } EXTNAME;
static EXTNAME g_extNames[] = {
    { "kernelbase.dll", "GetEnvironmentVariableW", (void*)H_GetEnvironmentVariableW, (void**)&O_GetEnvironmentVariableW, 0 },
    { "kernelbase.dll", "GetEnvironmentVariableA", (void*)H_GetEnvironmentVariableA, (void**)&O_GetEnvironmentVariableA, 0 },
    { "kernelbase.dll", "GetEnvironmentStringsW", (void*)H_GetEnvironmentStringsW, (void**)&O_GetEnvironmentStringsW, 0 },
    { "kernelbase.dll", "GetTimeZoneInformation", (void*)H_GetTimeZoneInformation, (void**)&O_GetTimeZoneInformation, 0 },
    { "kernelbase.dll", "GetDynamicTimeZoneInformation", (void*)H_GetDynamicTimeZoneInformation, (void**)&O_GetDynamicTimeZoneInformation, 0 },
    { "kernelbase.dll", "GetUserDefaultLocaleName", (void*)H_GetUserDefaultLocaleName, (void**)&O_GetUserDefaultLocaleName, 0 },
    { "kernelbase.dll", "GetUserDefaultLCID", (void*)H_GetUserDefaultLCID, (void**)&O_GetUserDefaultLCID, 0 },
    { "kernelbase.dll", "GetUserGeoID", (void*)H_GetUserGeoID, (void**)&O_GetUserGeoID, 0 },
    { "kernelbase.dll", "RegGetValueW", (void*)H_RegGetValueW, (void**)&O_RegGetValueW, 0 },
    { "kernelbase.dll", "RegGetValueA", (void*)H_RegGetValueA, (void**)&O_RegGetValueA, 0 },
    { "kernelbase.dll", "RegQueryValueExW", (void*)H_RegQueryValueExW, (void**)&O_RegQueryValueExW, 0 },
    { "kernelbase.dll", "RegQueryValueExA", (void*)H_RegQueryValueExA, (void**)&O_RegQueryValueExA, 0 },
    { "advapi32.dll", "GetUserNameW", (void*)H_GetUserNameW, (void**)&O_GetUserNameW, 0 },
    { "advapi32.dll", "GetUserNameA", (void*)H_GetUserNameA, (void**)&O_GetUserNameA, 0 },
};
static int g_extNamesN = sizeof(g_extNames) / sizeof(g_extNames[0]);

static int install_inline_hooks(void)
{
    int n = 0, all = 1;
    int limit = CFGI(L"debug.inlineprobe", 99);   /* 二分探针:只装前 N 个 */

    for (int i = 0; i < g_extNamesN && i < limit; ++i) {
        EXTNAME* e = &g_extNames[i];
        if (e->done) continue;
        wchar_t wmod[64] = {0};
        MultiByteToWideChar(CP_ACP, 0, e->mod, -1, wmod, 64);
        HMODULE m = GetModuleHandleW(wmod);
        if (!m) { all = 0; continue; }
        FARPROC f = (FARPROC)GetProcAddress(m, e->fn);
        if (!f) { all = 0; continue; }
        if (!*(void**)e->orig) *(void**)e->orig = (void*)f;
        BYTE* tramp = NULL;

        if (!install_export_hook((BYTE*)f, e->detour, &tramp)) {

            log_hit("loader", "inline refuse");
            e->done = 2;
            continue;
        }
        *(void**)e->orig = tramp;
        e->done = 1;
        n++;

    }
    return all ? 1 : n;
}
/* ---------- 子进程传播 ---------- */
static BOOL inject_into(HANDLE hProcess)
{
    if (!g_selfPathW[0] || !hProcess) return FALSE;
    SIZE_T bytes = (wcslen(g_selfPathW) + 1) * sizeof(WCHAR);
    LPVOID remote = VirtualAllocEx(hProcess, NULL, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) return FALSE;
    if (!WriteProcessMemory(hProcess, remote, g_selfPathW, bytes, NULL)) return FALSE;
    FARPROC ll = (FARPROC)O_LoadLibraryW;
    if (!ll) ll = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
    HANDLE t = CreateRemoteThread(hProcess, NULL, 0, (LPTHREAD_START_ROUTINE)ll, remote, 0, NULL);
    if (!t) return FALSE;
    WaitForSingleObject(t, 5000);
    DWORD code = 0;
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
    return code != 0;
}
static BOOL WINAPI H_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                    BOOL inh, DWORD flags2, LPVOID env, LPCWSTR cwd,
                                    LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi)
{
    DWORD nf = flags2;
    BOOL needResume = FALSE;
    /* D 轮:档案标记经环境继承传给子进程(仅链内进程带档案时) */
    wchar_t oldMark[260] = {0};
    BOOL hadMark = FALSE;
    int passMark = (g_appIdx >= 0 && g_appAnchor[0]);
    if (passMark) {
        hadMark = GetEnvironmentVariableW(L"PG_PROFILE", oldMark, 260);
        SetEnvironmentVariableW(L"PG_PROFILE", g_appAnchor);
    }
    if (inject_children() && !(flags2 & CREATE_SUSPENDED)) { nf |= CREATE_SUSPENDED; needResume = TRUE; }
    BOOL ok = O_CreateProcessW(app, cmd, pa, ta, inh, nf, env, cwd, si, pi);
    if (passMark) {
        if (hadMark) SetEnvironmentVariableW(L"PG_PROFILE", oldMark);
        else SetEnvironmentVariableW(L"PG_PROFILE", NULL);
    }
    if (ok && pi && inject_children()) {
        inject_into(pi->hProcess);
        if (needResume) ResumeThread(pi->hThread);
        log_hit("propagate", "CreateProcessW");
    }
    return ok;
}
static BOOL WINAPI H_CreateProcessA(LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
                                    BOOL inh, DWORD flags2, LPVOID env, LPCSTR cwd,
                                    LPSTARTUPINFOA si, LPPROCESS_INFORMATION pi)
{
    DWORD nf = flags2;
    BOOL needResume = FALSE;
    wchar_t oldMark2[260] = {0};
    BOOL hadMark2 = FALSE;
    int passMark2 = (g_appIdx >= 0 && g_appAnchor[0]);
    if (passMark2) {
        hadMark2 = GetEnvironmentVariableW(L"PG_PROFILE", oldMark2, 260);
        SetEnvironmentVariableW(L"PG_PROFILE", g_appAnchor);
    }
    if (inject_children() && !(flags2 & CREATE_SUSPENDED)) { nf |= CREATE_SUSPENDED; needResume = TRUE; }
    BOOL ok = O_CreateProcessA(app, cmd, pa, ta, inh, nf, env, cwd, si, pi);
    if (passMark2) {
        if (hadMark2) SetEnvironmentVariableW(L"PG_PROFILE", oldMark2);
        else SetEnvironmentVariableW(L"PG_PROFILE", NULL);
    }
    if (ok && pi && inject_children()) {
        inject_into(pi->hProcess);
        if (needResume) ResumeThread(pi->hThread);
        log_hit("propagate", "CreateProcessA");
    }
    return ok;
}

/* ---------- 加载器相关(保持钩子覆盖新模块/动态解析) ---------- */
static HMODULE g_exeBase = NULL;

/* debug.patchextra 条目格式:`模块名` 或 `模块名:api1,api2`(仅补指定名字)。
 * 返回 1=命中;命中时把 api 过滤串(宽字符,逗号分隔;空=全部)写入 outFilter。 */
static int match_patchextra(const wchar_t* fname, wchar_t* outFilter, SIZE_T outCap)
{
    wchar_t extra[512] = {0};
    wcsncpy(extra, CFGW(L"debug.patchextra", L""), 511); extra[511] = 0;
    if (!extra[0]) return 0;
    wchar_t* ctx = NULL;
    wchar_t* tok = wcstok_s(extra, L";", &ctx);
    for (; tok; tok = wcstok_s(NULL, L";", &ctx)) {
        if (!*tok) continue;
        wchar_t* colon = wcschr(tok, L':');
        if (colon) *colon = 0;
        if (_wcsicmp(tok, fname) != 0) continue;
        if (outFilter && outCap) {
            if (colon) { wcsncpy(outFilter, colon + 1, outCap - 1); outFilter[outCap - 1] = 0; }
            else outFilter[0] = 0;   /* 无冒号 = 该模块全部匹配名 */
        }
        return 1;
    }
    return 0;
}

static void modname_of(const wchar_t* tok, wchar_t* out, SIZE_T cap)
{
    wcsncpy(out, tok, cap - 1); out[cap - 1] = 0;
    wchar_t* c = wcschr(out, L':');
    if (c) *c = 0;
}
static int module_in_patchextra(const wchar_t* fname)
{
    wchar_t f[512];
    return match_patchextra(fname, f, 512);
}

static void patch_module_if_allowed(HMODULE m)
{
    if (CFGI(L"debug.exeonly", 1)) {
        if (!m) return;
        wchar_t name[MAX_PATH] = {0};
        if (!GetModuleFileNameW(m, name, MAX_PATH)) return;
        const wchar_t* base = wcsrchr(name, L'\\');
        base = base ? base + 1 : name;
        wchar_t flt[512];
        if (match_patchextra(base, flt, 512)) patch_iat_for_module_f(m, flt);
        return;
    }
    patch_iat_for_module(m);
}
static HMODULE WINAPI H_LoadLibraryW(LPCWSTR f)  { HMODULE m = O_LoadLibraryW(f);  if (m) patch_module_if_allowed(m); return m; }
static HMODULE WINAPI H_LoadLibraryA(LPCSTR f)   { HMODULE m = O_LoadLibraryA(f);  if (m) patch_module_if_allowed(m); return m; }
static HMODULE WINAPI H_LoadLibraryExW(LPCWSTR f, HANDLE h, DWORD fl)  { HMODULE m = O_LoadLibraryExW(f, h, fl);  if (m) patch_module_if_allowed(m); return m; }
static HMODULE WINAPI H_LoadLibraryExA(LPCSTR f, HANDLE h, DWORD fl)   { HMODULE m = O_LoadLibraryExA(f, h, fl);  if (m) patch_module_if_allowed(m); return m; }
static FARPROC WINAPI H_GetProcAddress(HMODULE m, LPCSTR name)
{
    FARPROC p = O_GetProcAddress(m, name);
    if (!p || !name) return p;
    void* stub = find_stub(name);
    if (stub) { log_hit("resolve", "GetProcAddress"); return (FARPROC)stub; }
    return p;
}

/* ------------------------------------------------------------------ */
/* IAT 引擎                                                            */
/* ------------------------------------------------------------------ */
static volatile LONG g_patchedCount = 0;

typedef struct { BYTE pad[0x10]; LIST_ENTRY InLoadOrder; LIST_ENTRY InMemoryOrder; LIST_ENTRY InInitOrder; } PG_LDR_DATA;
typedef struct { BYTE pad[0x18]; PG_LDR_DATA* Ldr; } PG_PEB;

static void* get_peb(void)
{
    void* peb = NULL;
    __asm__ volatile ("mov %%gs:0x60, %0" : "=r"(peb));
    return peb;
}

static void patch_iat_for_module(HMODULE base);
static void patch_iat_for_module_f(HMODULE base, const wchar_t* nameFilter);

/* patchextra 看门狗:白名单模块(如 clr.dll)后加载时,出现即补丁。
 * patch_iat_for_module 幂等(已是 stub 的槽位跳过),重复扫无害。 */
static DWORD WINAPI patch_watchdog(LPVOID arg)
{
    (void)arg;
    int idleRounds = 0;
    int inlineRetryDone = 0;
    for (;;) {
        wchar_t extra[512] = {0};
        wcsncpy(extra, CFGW(L"debug.patchextra", L""), 511); extra[511] = 0;
        if (extra[0]) {
            /* 已补过的模块跳过(去重) */
            static wchar_t doneMods[32][64];
            static int doneN = 0;
            wchar_t* ctx = NULL;
            wchar_t* tok = wcstok_s(extra, L";", &ctx);
            for (; tok; tok = wcstok_s(NULL, L";", &ctx)) {
                if (!*tok) continue;
                wchar_t mn2[128], flt2[512];
                modname_of(tok, mn2, 128);
                HMODULE m = GetModuleHandleW(mn2);
                if (!(m && match_patchextra(mn2, flt2, 512))) continue;
                int seen = 0;
                for (int i = 0; i < doneN; ++i)
                    if (_wcsicmp(doneMods[i], mn2) == 0) { seen = 1; break; }
                if (!seen && doneN < 32) {
                    patch_iat_for_module_f(m, flt2);
                    wcsncpy(doneMods[doneN++], mn2, 63);
                    idleRounds = 0;
                }
            }
        }
        /* A 项补装:DllMain 时 advapi32 缺失的函数,这里重试(仅针对 done==0)。
         * 运行期写跳转有竞态风险,故只做一次尝试,失败即放弃(安全优先)。 */
        if (CFGI(L"debug.inline", 0) && !inlineRetryDone) {
            static int pending = 0;
            for (int i = 0; i < g_extNamesN; ++i)
                if (g_extNames[i].done == 0) { pending = 1; break; }
            if (pending) install_inline_hooks();
            else inlineRetryDone = 1;
        }
        Sleep(idleRounds > 25 ? 2000 : 200);   /* 空闲退避:200ms -> 2s */
        idleRounds++;
    }
    return 0;
}

static void patch_all_modules(void)
{
    /* 用公共 API 枚举模块(实测本机手搓 PEB 偏移不可靠);
     * DllMain 同线程下 loader lock 可重入,EnumProcessModules 安全。
     * 此时目标主线程仍被挂起,模块列表是静态的。 */
    HMODULE mods[512];
    DWORD needed = 0;
    if (!O_EnumProcessModules) {
        HMODULE k = GetModuleHandleA("kernel32.dll");
        if (k) O_EnumProcessModules = (pfn_EnumProcessModules)(void*)GetProcAddress(k, "K32EnumProcessModules");
    }
    if (!O_EnumProcessModules) return;
    if (!O_EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed)) return;
    int n = (int)(needed / sizeof(HMODULE));
    if (n > 512) n = 512;
    /* debug.exeonly=1(默认):只打主程序的 IAT,系统 DLL 的内部调用链不动
     * (kernel32/ucrtbase 自己的 IAT 被改后会在 CRT 初始化期崩掉)。
     * 运行时动态解析(GetProcAddress)的调用方仍会被 H_GetProcAddress 覆盖。 */
    int exeOnly = CFGI(L"debug.exeonly", 1);
    if (exeOnly) {
        patch_iat_for_module(g_exeBase ? g_exeBase : GetModuleHandleW(NULL));
        /* 白名单模块(已加载的)也打 */
        wchar_t extra[512] = {0};
        wcsncpy(extra, CFGW(L"debug.patchextra", L""), 511); extra[511] = 0;
        if (extra[0]) {
            wchar_t* ctx = NULL;
            wchar_t* tok = wcstok_s(extra, L";", &ctx);
            for (; tok; tok = wcstok_s(NULL, L";", &ctx)) {
                if (*tok) {
                    wchar_t mn[128], flt[512];
                    modname_of(tok, mn, 128);
                    HMODULE m = GetModuleHandleW(mn);
                    if (m && match_patchextra(mn, flt, 512)) patch_iat_for_module_f(m, flt);
                }
            }
        }
        return;
    }
    for (int i = 0; i < n; ++i)
        patch_iat_for_module(mods[i]);
}

static void patch_iat_for_module(HMODULE base)
{
    patch_iat_for_module_f(base, NULL);
}
static void patch_iat_for_module_f(HMODULE base, const wchar_t* nameFilter)
{
    if (!base || base == g_self) return;
    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((BYTE*)base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return;
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!rva) return;
    int localPatched = 0;
    char modNameA[MAX_PATH] = {0}, namesBuf[1600] = {0};
    size_t nbLen = 0;
    GetModuleFileNameA(base, modNameA, MAX_PATH);
    PIMAGE_IMPORT_DESCRIPTOR imp = (PIMAGE_IMPORT_DESCRIPTOR)((BYTE*)base + rva);
    for (; imp->Name; ++imp) {
        PIMAGE_THUNK_DATA intT = imp->OriginalFirstThunk
            ? (PIMAGE_THUNK_DATA)((BYTE*)base + imp->OriginalFirstThunk)
            : (PIMAGE_THUNK_DATA)((BYTE*)base + imp->FirstThunk);
        PIMAGE_THUNK_DATA iatT = (PIMAGE_THUNK_DATA)((BYTE*)base + imp->FirstThunk);
        for (; intT->u1.AddressOfData; ++intT, ++iatT) {
            if (IMAGE_SNAP_BY_ORDINAL(intT->u1.Ordinal)) continue;
            PIMAGE_IMPORT_BY_NAME byName = (PIMAGE_IMPORT_BY_NAME)((BYTE*)base + intT->u1.AddressOfData);
            const char* fn = (const char*)byName->Name;
            if (nameFilter && nameFilter[0]) {
                wchar_t wfn[128] = {0};
                MultiByteToWideChar(CP_ACP, 0, fn, -1, wfn, 128);
                int inList = 0;
                wchar_t* fctx = NULL; wchar_t fbuf[512]; wcsncpy(fbuf, nameFilter, 511); fbuf[511] = 0;
                wchar_t* ftok = wcstok_s(fbuf, L",", &fctx);
                for (; ftok; ftok = wcstok_s(NULL, L",", &fctx))
                    if (*ftok && _wcsicmp(ftok, wfn) == 0) { inList = 1; break; }
                if (!inList) continue;
            }
            void* stub = find_stub(fn);
            if (stub && iatT->u1.Function != (ULONG_PTR)stub) {
                DWORD oldp = 0;
                if (VirtualProtect(&iatT->u1.Function, sizeof(void*), PAGE_READWRITE, &oldp)) {
                    iatT->u1.Function = (ULONG_PTR)stub;
                    VirtualProtect(&iatT->u1.Function, sizeof(void*), oldp, &oldp);
                    InterlockedIncrement(&g_patchedCount);
                    ++localPatched;
                    if (nbLen < sizeof(namesBuf) - 40) {
                        nbLen += (size_t)snprintf(namesBuf + nbLen, sizeof(namesBuf) - nbLen, " %s", fn);
                    }
                }
            }
        }
    }
    if (localPatched && CFGI(L"debug.logdisk", 0)) {   /* 抓取行为开关,默认零写盘 */
        char lgpath[MAX_PATH] = {0}; debug_log_path(lgpath, MAX_PATH);
        FILE* df = fopen(lgpath, "a");
        if (df) {
            const char* s = strrchr(modNameA, '\\');
            fprintf(df, "   module=%s patched=%d names:%s\n", s ? s + 1 : modNameA, localPatched, namesBuf);
            fclose(df);
        }
    }
}

/* ------------------------------------------------------------------ */
/* 原函数解析与初始化                                                   */
/* ------------------------------------------------------------------ */
static HMODULE mod_get(const char* dll, int loadMissing)
{
    HMODULE m = GetModuleHandleA(dll);
    if (!m && loadMissing) m = LoadLibraryA(dll);
    return m;
}

static void resolve_originals(int loadMissing)
{
    HMODULE m;
#define RES(dll, fn) do { m = mod_get(dll, loadMissing); if (m) O_##fn = (pfn_##fn)(void*)GetProcAddress(m, #fn); } while (0)
    RES("advapi32.dll", GetUserNameW);
    RES("advapi32.dll", GetUserNameA);
    RES("secur32.dll", GetUserNameExW);
    RES("secur32.dll", GetUserNameExA);
    RES("kernel32.dll", GetComputerNameW);
    RES("kernel32.dll", GetComputerNameA);
    RES("kernel32.dll", GetComputerNameExW);
    RES("kernel32.dll", GetComputerNameExA);
    RES("ws2_32.dll", gethostname);
    RES("kernel32.dll", GetLocaleInfoW);
    RES("kernel32.dll", GetLocaleInfoA);
    RES("kernel32.dll", GetUserDefaultLCID);
    RES("kernel32.dll", GetSystemDefaultLCID);
    RES("kernel32.dll", GetUserDefaultLangID);
    RES("kernel32.dll", GetSystemDefaultLangID);
    RES("kernel32.dll", GetUserDefaultUILanguage);
    RES("kernel32.dll", GetSystemDefaultUILanguage);
    RES("kernel32.dll", GetUserDefaultLocaleName);
    RES("kernel32.dll", GetSystemDefaultLocaleName);
    RES("kernel32.dll", GetUserGeoID);
    RES("kernel32.dll", GetTimeZoneInformation);
    RES("kernel32.dll", GetDynamicTimeZoneInformation);
    RES("kernel32.dll", GetTimeZoneInformationForYear);
    RES("kernel32.dll", GetSystemInfo);
    RES("kernel32.dll", GetNativeSystemInfo);
    RES("kernel32.dll", GlobalMemoryStatusEx);
    RES("kernel32.dll", GetPhysicallyInstalledSystemMemory);
    RES("kernel32.dll", GetSystemPowerStatus);
    RES("kernel32.dll", GetEnvironmentVariableW);
    RES("kernel32.dll", GetEnvironmentVariableA);
    RES("kernel32.dll", GetEnvironmentStringsW);
    RES("advapi32.dll", RegOpenKeyExW);
    RES("advapi32.dll", RegOpenKeyExA);
    RES("advapi32.dll", RegCreateKeyExW);
    RES("advapi32.dll", RegCreateKeyExA);
    RES("advapi32.dll", RegQueryValueExW);
    RES("advapi32.dll", RegQueryValueExA);
    RES("advapi32.dll", RegGetValueW);
    RES("advapi32.dll", RegGetValueA);
    RES("advapi32.dll", RegCloseKey);
    RES("iphlpapi.dll", GetExtendedTcpTable);
    RES("iphlpapi.dll", GetExtendedUdpTable);
    RES("iphlpapi.dll", GetAdaptersAddresses);
    RES("user32.dll", SetWindowsHookExW);
    RES("user32.dll", SetWindowsHookExA);
    RES("user32.dll", GetAsyncKeyState);
    RES("user32.dll", GetKeyState);
    RES("user32.dll", GetKeyboardState);
    RES("user32.dll", GetClipboardData);
    RES("user32.dll", GetForegroundWindow);
    RES("user32.dll", GetWindowTextW);
    RES("user32.dll", GetSystemMetrics);
    RES("user32.dll", GetLastInputInfo);
    RES("kernel32.dll", GetTickCount64);
    RES("user32.dll", EnumDisplayDevicesW);
    RES("kernel32.dll", GetSystemFirmwareTable);
    RES("ole32.dll", CoCreateInstance);
    RES("ole32.dll", CoCreateInstanceEx);
    RES("kernel32.dll", CreateProcessW);
    RES("kernel32.dll", CreateProcessA);
    RES("kernel32.dll", LoadLibraryW);
    RES("kernel32.dll", LoadLibraryA);
    RES("kernel32.dll", LoadLibraryExW);
    RES("kernel32.dll", LoadLibraryExA);
    RES("kernel32.dll", GetProcAddress);
    RES("kernel32.dll", Module32FirstW);
    RES("kernel32.dll", Process32FirstW);
    RES("kernel32.dll", Process32NextW);
    RES("kernel32.dll", Process32First);
    RES("advapi32.dll", RegEnumKeyExW);
    RES("advapi32.dll", RegEnumKeyExA);
    RES("advapi32.dll", RegEnumKeyW);
    RES("advapi32.dll", RegEnumKeyA);
    RES("advapi32.dll", RegEnumValueW);
    RES("advapi32.dll", RegEnumValueA);
    RES("ws2_32.dll", getaddrinfo);
    RES("ws2_32.dll", GetAddrInfoW);
    RES("kernel32.dll", Process32Next);
    RES("kernel32.dll", Module32NextW);
    RES("kernel32.dll", Module32First);
    RES("kernel32.dll", Module32Next);
    /* EnumProcessModules: kernel32 以 K32 前缀导出 */
    do { m = mod_get("kernel32.dll", loadMissing);
         if (m) O_EnumProcessModules = (pfn_EnumProcessModules)(void*)GetProcAddress(m, "K32EnumProcessModules"); } while (0);
#undef RES
}

/* 派生伪装值(在 DllMain 同步阶段构建) */
static void init_derived(void)
{
    const wchar_t* user = CFGW(L"identity.username", L"Alex");
    wcsncpy(g_procFakePath, CFGW(L"process.fakepath", L"C:\\Windows\\System32\\svchost.exe"), MAX_PATH - 1);
    g_procFakePath[MAX_PATH - 1] = 0;
    wcsncpy(g_procFakeCmd, CFGW(L"process.fakecmd", L"\"C:\\Windows\\System32\\svchost.exe\" -k netsvcs"), 511);
    g_procFakeCmd[511] = 0;
    _snwprintf(g_userProfile, 256, L"C:\\Users\\%s", user);   g_userProfile[255] = 0;
    _snwprintf(g_homePath, 256, L"\\Users\\%s", user);        g_homePath[255] = 0;
    _snwprintf(g_logonServer, 256, L"\\\\%s", CFGW(L"identity.computer", L"HUAWEI-PC")); g_logonServer[255] = 0;
    _snwprintf(g_cpuIdent, 256, L"%s, %s",
               CFGW(L"hardware.cpuident", L"Huawei Family 6 Model 0 Stepping 1"),
               CFGW(L"hardware.cpuvendor", L"Huawei"));
    g_cpuIdent[255] = 0;
    _snwprintf(g_coresStr, 32, L"%d", CFGI(L"hardware.cores", 16));
    _snwprintf(g_fakeGuid2, 128, L"{%s}", CFGW(L"identity.machineguid", L"00000000-0000-0000-0000-000000000000"));
    g_fakeGuid2[127] = 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
    (void)r;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = h;
        DisableThreadLibraryCalls(h);
        GetModuleFileNameW(h, g_selfPathW, MAX_PATH);

        char exeA[MAX_PATH] = {0};
        GetModuleFileNameA(NULL, exeA, MAX_PATH);
        const char* sl = strrchr(exeA, '\\');
        snprintf(g_exeNameA, sizeof(g_exeNameA), "%s", sl ? sl + 1 : exeA);

        InitializeCriticalSection(&g_regLock);
        InitializeCriticalSection(&g_askLock);
        InitializeCriticalSection(&g_snapLock);

        char ini[MAX_PATH] = {0};
        DWORD n = GetEnvironmentVariableA("PERMSGUARD_CONFIG", ini, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) {
            /* 回退:<dll目录>\..\config\hook-values.ini */
            wchar_t dir[MAX_PATH];
            wcsncpy(dir, g_selfPathW, MAX_PATH - 1); dir[MAX_PATH-1] = 0;
            wchar_t* s2 = wcsrchr(dir, L'\\');
            if (s2) *s2 = 0;
            wchar_t wini[MAX_PATH];
            _snwprintf(wini, MAX_PATH, L"%s\\..\\config\\hook-values.ini", dir);
            wini[MAX_PATH-1] = 0;
            WideCharToMultiByte(CP_UTF8, 0, wini, -1, ini, MAX_PATH, NULL, NULL);
        }
        if (ini[0]) cfg_load(ini);
        {   /* D 轮:每应用档案 */
            wchar_t pdir[MAX_PATH];
            wcsncpy(pdir, g_selfPathW, MAX_PATH - 1); pdir[MAX_PATH-1] = 0;
            wchar_t* s3 = wcsrchr(pdir, L'\\');
            if (s3) *s3 = 0;
            wchar_t pini[MAX_PATH];
            _snwprintf(pini, MAX_PATH, L"%s\\..\\config\\perapp.ini", pdir);
            pini[MAX_PATH-1] = 0;
            char piniA[MAX_PATH] = {0};
            WideCharToMultiByte(CP_UTF8, 0, pini, -1, piniA, MAX_PATH, NULL, NULL);
            perapp_load(piniA);
            perapp_assign();
        }
        g_mask = (unsigned)app_flag(L"debug.mask", CFGI(L"debug.mask", 2047));
        g_exeBase = GetModuleHandleW(NULL);

        /* 注入发生在目标主线程被挂起时:其静态导入(secur32/iphlpapi/ole32/ws2_32)
         * 均已加载。同步完成解析+打补丁,启动器等 LoadLibrary 返回后再 Resume,
         * 彻底避免「主线程先跑、补丁后到」的竞态。DllMain 内不做任何 LoadLibrary。 */
        resolve_originals(0);
        g_initTick = O_GetTickCount64 ? O_GetTickCount64() : 0;
        init_derived();
        g_inDllMain = 1;
        patch_all_modules();
        if (spoof_processes() && CFGI(L"debug.nqip", 1)) install_nqip_hook();
        /* A 项:导出级 inline hook 也在 DllMain 同步装(主线程挂起、无并发执行者,
         * 避免运行期写 14 字节跳转与其他线程竞态;advapi32 缺失时由 watchdog 补装) */
        if (CFGI(L"debug.inline", 0)) install_inline_hooks();
        if (CFGW(L"debug.patchextra", L"")[0] || CFGI(L"debug.inline", 0)) {
            HANDLE t = CreateThread(NULL, 0, patch_watchdog, NULL, 0, NULL);
            if (t) CloseHandle(t);
        }

        /* 调试:记录打点数量(仅当抓取行为开关 debug.logdisk=1,默认零写盘) */
        if (CFGI(L"debug.logdisk", 0)) {
            char lgpath[MAX_PATH] = {0}; debug_log_path(lgpath, MAX_PATH);
        FILE* df = fopen(lgpath, "a");
            if (df) {
                fprintf(df, "pid=%lu exe=%s patched=%ld\n",
                        (unsigned long)GetCurrentProcessId(), g_exeNameA, (long)g_patchedCount);
                fclose(df);
            }
        }
    }
    g_inDllMain = 0;
        return TRUE;
}
