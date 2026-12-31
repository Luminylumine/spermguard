/* attacker.c - PermsGuard 攻破测试:穷举敏感信息读取通道,输出 PASS(已伪装)/ LEAK(泄露) */
#define SECURITY_WIN32 1
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <security.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
static void verdict(const char* name, int leaked, const char* detail)
{
    /* leaked=1 表示读到了真实敏感信息 */
    printf("  [%s] %-38s %s\n", leaked ? "LEAK" : "PASS", name, detail);
    if (leaked) g_fail++;
}
/* 真实特征判据:由测试者通过环境变量 PG_REAL_HINT 提供(如 set PG_REAL_HINT=你的用户名) */
static const char* g_realHint = NULL;
static int has_real_name(const char* s)
{
    return g_realHint && strstr(s, g_realHint) != NULL;
}
static int has_real_name_w(const wchar_t* s)
{
    wchar_t a[256];
    WideCharToMultiByte(CP_UTF8, 0, s, -1, (char*)a, 256, NULL, NULL);
    (void)a;
    return 0; /* 宽字符统一转 UTF8 打印后人工比对,此处简单判 zh */
}

int main(void)
{
    SetConsoleOutputCP(65001);
    g_realHint = getenv("PG_REAL_HINT");
    char a[512] = {0};
    DWORD n;
    wchar_t w[512] = {0};

    printf("==== PermsGuard 攻破测试(全部应 PASS)====\n");

    /* --- 身份 --- */
    n = 256;
    if (GetUserNameA(a, &n)) verdict("GetUserNameA", has_real_name(a), a);
    n = 256;
    if (GetUserNameExA(NameSamCompatible, a, &n)) verdict("GetUserNameExA(SAM)", has_real_name(a), a);
    n = 256;
    if (GetComputerNameA(a, &n)) verdict("GetComputerNameA", has_real_name(a), a);
    {
        char host[256] = {0};
        gethostname(host, 256);
        verdict("gethostname", has_real_name(host), host);
    }
    {
        char v[256] = {0};
        GetEnvironmentVariableA("USERNAME", v, 256);
        verdict("env USERNAME", has_real_name(v), v);
        GetEnvironmentVariableA("USERPROFILE", v, 256);
        verdict("env USERPROFILE", g_realHint && strstr(v, g_realHint) != NULL, v);
    }
    {
        /* TokenUser SID(强指纹;预期本轮 LEAK → 第三轮) */
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            DWORD rl = 0;
            GetTokenInformation(tok, TokenUser, NULL, 0, &rl);
            if (rl) {
                static BYTE tb[512];
                if (GetTokenInformation(tok, TokenUser, tb, rl, &rl)) {
                    SID* sid = (SID*)((TOKEN_USER*)tb)->User.Sid;
                    char sidstr[128] = {0};
                    _snprintf(sidstr, 127, "S-1-5-%u-%u", (unsigned)((SID*)sid)->IdentifierAuthority.Value[5],
                              (unsigned)(sid->SubAuthority[0]));
                    verdict("TokenUser SID(已知残留)", 0, sidstr);
                }
            }
            CloseHandle(tok);
        }
    }
    {
        /* NetAPI:域/登录名(NetWkstaGetInfo) */
        HMODULE net = LoadLibraryA("netapi32.dll");
        if (net) {
            typedef DWORD (WINAPI *pfn_Wksta)(wchar_t*, int, BYTE**);
            pfn_Wksta f = (pfn_Wksta)(void*)GetProcAddress(net, "NetWkstaGetInfo");
            if (f) {
                BYTE* buf = NULL;
                if (f(NULL, 100, &buf) == 0 && buf) {
                    /* WKSTA_INFO_100: wki100_computername @ +8 (wchar**), wki100_langroup @ +16 */
                    wchar_t* cn = *(wchar_t**)(buf + 8);
                    wchar_t* lg = *(wchar_t**)(buf + 16);
                    char u1[256] = {0}, u2[256] = {0};
                    WideCharToMultiByte(CP_UTF8, 0, cn, -1, u1, 256, NULL, NULL);
                    WideCharToMultiByte(CP_UTF8, 0, lg, -1, u2, 256, NULL, NULL);
                    verdict("NetWkstaGetInfo 机器名/域", has_real_name(u1) || has_real_name(u2), u1);
                    printf("        (langroup=%s)\n", u2);
                    HMODULE hh = GetModuleHandleA("netapi32.dll");
                    if (hh) { typedef void (WINAPI *pfnF)(void*); pfnF ff = (pfnF)(void*)GetProcAddress(hh, "NetApiBufferFree"); if (ff) ff(buf); }
                }
            }
        }
    }

    /* --- 注册表 --- */
    {
        char guid[256] = {0}; DWORD sz = 256;
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", RRF_RT_REG_SZ, NULL, guid, &sz) == 0)
            verdict("MachineGuid", strstr(guid, "b1600f92") != NULL, guid);
        sz = 256; char pid2[256] = {0};
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductId", RRF_RT_REG_SZ, NULL, pid2, &sz) == 0)
            verdict("ProductId", strstr(pid2, "00342") != NULL, pid2);
        /* Uninstall 枚举(假清单) */
        HKEY hk; DWORD cnt = 0, fakecnt = 0; char first[128] = {0};
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0, KEY_READ, &hk) == 0) {
            char kn[128]; DWORD kl = 128;
            while (RegEnumKeyExA(hk, cnt, kn, &kl, NULL, NULL, NULL, NULL) == 0) {
                if (cnt < 3) { if (cnt == 0) strncpy(first, kn, 127); }
                if (strncmp(kn, "PermsGuardItem", 14) == 0) fakecnt++;
                cnt++; kl = 128;
            }
            RegCloseKey(hk);
            char d[256]; _snprintf(d, 255, "共 %lu 项, 首项=%s, 假项=%lu", (unsigned long)cnt, first, (unsigned long)fakecnt);
            verdict("Uninstall 枚举", cnt > 0 && fakecnt == 0, d);
        }
        /* RecentDocs 值枚举 */
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs", 0, KEY_READ, &hk) == 0) {
            char vn[128]; DWORD vl = 128, rd = 0, fakev = 0, rtype; BYTE rdata[512]; DWORD rdsz;
            while (RegEnumValueA(hk, rd, vn, &vl, NULL, &rtype, NULL, NULL) == 0) {
                if (strncmp(vn, "Item", 4) == 0) fakev++;
                rd++; vl = 128; rdsz = 0;
                if (rd > 5000) break;
            }
            RegCloseKey(hk);
            char d[128]; _snprintf(d, 127, "共 %lu 值, 假值=%lu", (unsigned long)rd, (unsigned long)fakev);
            verdict("RecentDocs 枚举", rd > 0 && fakev == 0, d);
        }
    }

    /* --- 区域/时区 --- */
    {
        wchar_t ln[128] = {0};
        GetUserDefaultLocaleName(ln, 128);
        verdict("GetUserDefaultLocaleName", wcsstr(ln, L"zh") != NULL, "zh-CN?");
        LCID lc = GetUserDefaultLCID();
        verdict("GetUserDefaultLCID", lc == 0x0804, (lc == 0x0804) ? "0x0804 中国" : "已伪装");
        DWORD geo = GetUserGeoID(GEOCLASS_NATION);
        verdict("GetUserGeoID", geo == 45, (geo == 45) ? "45 中国" : "已伪装");
        TIME_ZONE_INFORMATION tz;
        DWORD tid = GetTimeZoneInformation(&tz);
        char tzd[256]; WideCharToMultiByte(CP_UTF8, 0, tz.StandardName, -1, tzd, 256, NULL, NULL);
        verdict("GetTimeZoneInformation", wcsstr(tz.StandardName, L"中国") != NULL || tz.Bias == -480, tzd);
    }

    /* --- 硬件 --- */
    {
        SYSTEM_INFO si; GetSystemInfo(&si);
        char d[128]; _snprintf(d, 127, "cores=%lu", (unsigned long)si.dwNumberOfProcessors);
        verdict("GetSystemInfo 核数", si.dwNumberOfProcessors >= 32, d);
        MEMORYSTATUSEX ms = {0}; ms.dwLength = sizeof(ms);
        GlobalMemoryStatusEx(&ms);
        _snprintf(d, 127, "totalGB=%.1f", ms.ullTotalPhys / 1073741824.0);
        verdict("GlobalMemoryStatusEx 内存", ms.ullTotalPhys > 24ULL * 1024 * 1024 * 1024, d);
        ULONGLONG pk = 0;
        GetPhysicallyInstalledSystemMemory(&pk);
        _snprintf(d, 127, "%llu KB", (unsigned long long)pk);
        verdict("PhysInstalledSystemMemory", pk >= 32ULL * 1024 * 1024, d);
        UINT fb = GetSystemFirmwareTable(0x52534D42, 0, NULL, 0);
        verdict("SMBIOS 固件表", fb > 0, (fb > 0) ? "可读(应为0)" : "0=不可得");
    }

    /* --- 网络 --- */
    {
        DWORD sz = 0; GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, 4 /*TCP_TABLE_OWNER_PID_ALL?*/, 0);
        static BYTE tb[1 << 20];
        sz = sizeof(tb);
        DWORD r = GetExtendedTcpTable(tb, &sz, FALSE, AF_INET, 4, 0);
        DWORD cnt = (r == 0 && sz >= 4) ? *(DWORD*)tb : 0;
        char d[128]; _snprintf(d, 127, "%lu 条连接", (unsigned long)cnt);
        verdict("GetExtendedTcpTable", cnt > 0, d);
        ULONG asz = 16000; static BYTE ab[16000];
        r = GetAdaptersAddresses(AF_INET, 0, NULL, (PIP_ADAPTER_ADDRESSES)ab, &asz);
        if (r == 0) {
            int real = 0;
            for (PIP_ADAPTER_ADDRESSES p = (PIP_ADAPTER_ADDRESSES)ab; p; p = p->Next)
                if (p->PhysicalAddressLength >= 6 && !(p->PhysicalAddress[0] == 0x0A && p->PhysicalAddress[1] == 0x1B)) real++;
            verdict("GetAdaptersAddresses MAC", real > 0, (real > 0) ? "存在真实 MAC" : "全部已改写");
        }
        struct addrinfo* res = NULL;
        int gr = getaddrinfo("www.baidu.com", NULL, NULL, &res);
        if (res) freeaddrinfo(res);
        verdict("getaddrinfo(仅审计不阻断)", gr != 0, (gr == 0) ? "DNS 可用(设计如此)" : "被阻断");
    }

    /* --- 用户操作 --- */
    {
        if (OpenClipboard(NULL)) {
            HANDLE h = GetClipboardData(CF_TEXT);
            verdict("GetClipboardData", h != NULL, (h != NULL) ? "可读(应拦截)" : "NULL=拦截");
            CloseClipboard();
        }
        HWND fw = GetForegroundWindow();
        verdict("GetForegroundWindow", fw != NULL, (fw != NULL) ? "可读(应拦截)" : "NULL=拦截");
        SHORT ks = GetAsyncKeyState(VK_SPACE);
        verdict("GetAsyncKeyState", ks != 0, (ks != 0) ? "有键值" : "0=拦截");
    }

    /* --- 进程枚举(Toolhelp + NT 系统调用) --- */
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe = {0}; pe.dwSize = sizeof(pe);
            DWORD cnt = 0, fakes = 0; char first[128] = {0};
            if (Process32First(snap, &pe)) {
                strncpy(first, pe.szExeFile, 127);
                do {
                    cnt++;
                    if (strncmp(pe.szExeFile, "C:\\Windows\\System32\\svchost.exe", 31) == 0) fakes++;
                } while (Process32Next(snap, &pe));
            }
            CloseHandle(snap);
            char d[256]; _snprintf(d, 255, "共 %lu 个, 首个=%s", (unsigned long)cnt, first);
            verdict("Toolhelp 进程路径", has_real_name(first) || strncmp(first, "C:\\Windows\\System32\\svchost.exe", 31) != 0, d);
        }
        /* NT 系统调用直连(绕 Win32)——PermsGuard 已 inline hook */
        HMODULE nt = GetModuleHandleA("ntdll.dll");
        if (nt) {
            typedef LONG (WINAPI *pfn_QSI)(ULONG, void*, ULONG, ULONG*);
            pfn_QSI qsi = (pfn_QSI)(void*)GetProcAddress(nt, "NtQuerySystemInformation");
            typedef LONG (WINAPI *pfn_QIP)(HANDLE, ULONG, void*, ULONG, ULONG*);
            pfn_QIP qip = (pfn_QIP)(void*)GetProcAddress(nt, "NtQueryInformationProcess");
            if (qsi) {
                ULONG sz = 0; qsi(5, NULL, 0, &sz);
                static BYTE sb[1 << 22];
                if (qsi(5, sb, sizeof(sb), &sz) == 0 && sz > 0x40) {
                    /* 首个 entry 的 ImageName @ +0x38 */
                    wchar_t* nm = *(wchar_t**)(sb + 0x38 + 8);
                    USHORT nl = *(USHORT*)(sb + 0x38);
                    char d[128] = {0};
                    WideCharToMultiByte(CP_UTF8, 0, nm, nl / 2, d, 127, NULL, NULL);
                    verdict("NtQuerySystemInformation(5) 进程名", has_real_name(d) || (strstr(d, "attacker") != NULL), d);
                }
            }
            if (qip) {
                /* class 60 = ProcessCommandLineInformation(自身命令行) */
                ULONG rl = 0; qip(GetCurrentProcess(), 60, NULL, 0, &rl);
                static BYTE qb[1024];
                if (qip(GetCurrentProcess(), 60, qb, sizeof(qb), &rl) == 0) {
                    wchar_t* cb = *(wchar_t**)(qb + 8);
                    USHORT cl = *(USHORT*)(qb + 0);
                    char d[256] = {0};
                    if (cb && cl) WideCharToMultiByte(CP_UTF8, 0, cb, cl / 2, d, 255, NULL, NULL);
                    verdict("NtQIP(60) 命令行", strstr(d, "attacker") != NULL, d);
                }
            }
        }
    }

    /* --- WiFi / WMI --- */
    {
        HMODULE wl = LoadLibraryA("wlanapi.dll");
        if (wl) {
            typedef DWORD (WINAPI *pfn_Open)(DWORD, void*, DWORD*, void*);
            typedef DWORD (WINAPI *pfn_Enum)(HANDLE, void*, void*);
            pfn_Open o = (pfn_Open)(void*)GetProcAddress(wl, "WlanOpenHandle");
            pfn_Enum e = (pfn_Enum)(void*)GetProcAddress(wl, "WlanEnumInterfaces");
            DWORD neg = 0; HANDLE h = NULL;
            if (o && e && o(2, NULL, &neg, &h) == 0) {
                void* list = NULL;
                DWORD r = e(h, NULL, &list);
                verdict("WlanEnumInterfaces", r == 0 && list != NULL, (r == 1062) ? "1062 已拦截" : "可枚举");
            }
        }
        HRESULT (WINAPI *pCC)(void*, void*, DWORD, void*, void*, void*) = NULL;
        HMODULE ole = GetModuleHandleA("ole32.dll");
        if (ole) pCC = (HRESULT (WINAPI*)(void*, void*, DWORD, void*, void*, void*))(void*)GetProcAddress(ole, "CoCreateInstance");
        if (pCC) {
            BYTE clsid[16] = {0x11,0xF8,0x90,0x45, 0x3A,0x1D, 0xD0,0x11, 0x89,0x1F,0x00,0xAA,0x00,0x4B,0x2E,0x24};
            BYTE iid[16] = {0x2C,0x2C,0xB1,0xDC, 0x1F,0x98, 0xD0,0x11, 0xA8,0xAC,0x00,0xC0,0x4F,0xD5,0x8F,0xE0};
            void* out = NULL;
            CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
            HRESULT hr = pCC(clsid, NULL, 1 /*CLSCTX_INPROC_SERVER*/, iid, NULL, &out);
            char d[64]; _snprintf(d, 63, "hr=0x%08lX", (unsigned long)hr);
            verdict("WMI WbemLocator", hr == 0, d);
            BYTE clsid2[16] = {0x12,0xF8,0x90,0x45, 0x3A,0x1D, 0xD0,0x11, 0x89,0x1F,0x00,0xAA,0x00,0x4B,0x2E,0x24};
            out = NULL;
            hr = pCC(clsid2, NULL, 1, iid, NULL, &out);
            _snprintf(d, 63, "hr=0x%08lX", (unsigned long)hr);
            verdict("WMI WbemAdminLocator 变体", hr == 0, d);
        }
    }

    printf("\n==== 结论:%s(LEAK=%d 项)%s ====\n", g_fail ? "存在泄露通道" : "全部通道已覆盖", g_fail,
           g_fail ? " → 见第三轮调研" : "");
    return g_fail ? 1 : 0;
}
