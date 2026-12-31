/* rogue.c - PermsGuard 流氓测试程序(靶子)。
 * 模拟一个"什么都想看看"的软件:枚举设备指纹/身份/区域/网络/用户操作等,
 * 输出一份"它能读到什么"的报告。用于对比 裸奔 vs 被 PermsGuard 接管。
 * 仅用于本机隐私防护研究,不做任何外传。
 */
#define SECURITY_WIN32 1
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <security.h>   /* GetUserNameExA / NameSamCompatible(链接 -lsecur32) */
#include <stdio.h>
#include <string.h>

#pragma GCC diagnostic ignored "-Wunused-variable"

static void line(const char* t) { printf("\n== %s ==\n", t); }

/* ACP(GBK)字符串转 UTF-8 打印,避免控制台乱码 */
static void print_acp(const char* s)
{
    wchar_t w[512]; char u[1024];
    if (!MultiByteToWideChar(CP_ACP, 0, s, -1, w, 512)) return;
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, u, 1024, NULL, NULL)) return;
    printf("%s", u);
}

int main(void)
{
    SetConsoleOutputCP(65001);

    line("身份 identity");
    {
        char u[256] = {0}; DWORD n = 256;
        if (GetUserNameA(u, &n)) { printf("  GetUserNameA        : "); print_acp(u); printf("\n"); }
        WCHAR uw[256] = {0}; n = 256;
        if (GetUserNameW(uw, &n)) { char a[256] = {0};
            WideCharToMultiByte(CP_UTF8,0,uw,-1,a,256,NULL,NULL);
            printf("  GetUserNameW        : %s\n", a); }
        char ex[512] = {0}; ULONG en = 512;
        if (GetUserNameExA(NameSamCompatible, ex, &en)) { printf("  GetUserNameExA(SAM) : "); print_acp(ex); printf("\n"); }
        char cn[256] = {0}; n = 256;
        if (GetComputerNameA(cn, &n)) printf("  GetComputerNameA    : %s\n", cn);
        char host[256] = {0};
        if (gethostname(host, 256) == 0) printf("  gethostname         : %s\n", host);
        printf("  env USERNAME        : %s\n", (GetEnvironmentVariableA("USERNAME", u, 256) ? u : "(null)"));
    }

    line("设备唯一指纹 machineGuid");
    {
        char guid[256] = {0}; DWORD sz = 256, type = 0;
        LSTATUS st = RegGetValueA(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", RRF_RT_REG_SZ, &type, guid, &sz);
        printf("  RegGetValue MachineGuid: %s (st=%ld)\n", st == ERROR_SUCCESS ? guid : "(err)", (long)st);
        char pid[128] = {0}; sz = 128;
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                         "ProductId", RRF_RT_REG_SZ, &type, pid, &sz) == ERROR_SUCCESS)
            printf("  ProductId           : %s\n", pid);
    }

    line("语言/区域 locale");
    {
        WCHAR ln[LOCALE_NAME_MAX_LENGTH] = {0};
        int k = GetUserDefaultLocaleName(ln, LOCALE_NAME_MAX_LENGTH);
        char a[128] = {0}; WideCharToMultiByte(CP_UTF8,0,ln,-1,a,128,NULL,NULL);
        printf("  GetUserDefaultLocaleName: %s (ret=%d)\n", a, k);
        char disp[256] = {0};
        GetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_SLANGUAGE, disp, 256);
        printf("  GetLocaleInfo SLANGUAGE : "); print_acp(disp); printf("\n");
        LCID lc = GetUserDefaultLCID();
        printf("  GetUserDefaultLCID  : 0x%04X\n", (unsigned)lc);
        printf("  GetUserDefaultLangID: 0x%04X\n", (unsigned)GetUserDefaultLangID());
    }

    line("时区 timezone");
    {
        TIME_ZONE_INFORMATION tz = {0};
        DWORD r = GetTimeZoneInformation(&tz);
        char sn[129] = {0}, dn[129] = {0};
        WideCharToMultiByte(CP_UTF8,0,tz.StandardName,-1,sn,129,NULL,NULL);
        WideCharToMultiByte(CP_UTF8,0,tz.DaylightName,-1,dn,129,NULL,NULL);
        printf("  GetTimeZoneInformation: id=%lu bias=%ld std=[%s] dst=[%s]\n",
               (unsigned long)r, (long)tz.Bias, sn, dn);
        DYNAMIC_TIME_ZONE_INFORMATION dtz = {0};
        DWORD r2 = GetDynamicTimeZoneInformation(&dtz);
        char key[257] = {0};
        WideCharToMultiByte(CP_UTF8,0,dtz.TimeZoneKeyName,-1,key,257,NULL,NULL);
        printf("  GetDynamicTimeZoneInfo: id=%lu key=[%s]\n", (unsigned long)r2, key);
    }

    line("硬件 hardware");
    {
        SYSTEM_INFO si = {0};
        GetSystemInfo(&si);
        printf("  GetSystemInfo       : arch=%u cores=%lu page=%lu\n",
               si.wProcessorArchitecture, (unsigned long)si.dwNumberOfProcessors,
               (unsigned long)si.dwPageSize);
        MEMORYSTATUSEX ms = {0}; ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms))
            printf("  GlobalMemoryStatusEx: total=%.1f GB\n", ms.ullTotalPhys / 1073741824.0);
        ULONGLONG kb = 0;
        if (GetPhysicallyInstalledSystemMemory(&kb))
            printf("  PhysInstalled       : %.1f GB\n", kb / 1048576.0);
        char pn[256] = {0}; DWORD sz = 256, t2 = 0;
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                         "ProcessorNameString", RRF_RT_REG_SZ, &t2, pn, &sz) == ERROR_SUCCESS)
            printf("  CPU (registry)      : %s\n", pn);
        char vid[64] = {0}; sz = 64;
        if (RegGetValueA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
                         "VendorIdentifier", RRF_RT_REG_SZ, &t2, vid, &sz) == ERROR_SUCCESS)
            printf("  CPU vendor (reg)    : %s\n", vid);
        char pi[256] = {0};
        GetEnvironmentVariableA("PROCESSOR_IDENTIFIER", pi, 256);
        printf("  env PROCESSOR_IDENTIFIER: %s\n", pi[0] ? pi : "(null)");
        UINT ftsz = GetSystemFirmwareTable(0x52534D42 /*'RSMB'*/, 0, NULL, 0);
        printf("  SMBIOS table size   : %u bytes (0=不可得)\n", (unsigned)ftsz);
    }

    line("网络指纹 network");
    {
        ULONG sz = 0;
        GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        char* buf = (char*)HeapAlloc(GetProcessHeap(), 0, sz);
        DWORD n = 0;
        if (buf && GetExtendedTcpTable(buf, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            PMIB_TCPTABLE_OWNER_PID t = (PMIB_TCPTABLE_OWNER_PID)buf;
            n = t->dwNumEntries;
            printf("  TCP connections     : %lu 条 (含 PID)\n", (unsigned long)n);
        } else printf("  TCP connections     : (读取失败)\n");
        if (buf) HeapFree(GetProcessHeap(), 0, buf);

        ULONG asz = 16000;
        PIP_ADAPTER_ADDRESSES aa = (PIP_ADAPTER_ADDRESSES)HeapAlloc(GetProcessHeap(), 0, asz);
        if (GetAdaptersAddresses(AF_INET, 0, NULL, aa, &asz) == NO_ERROR) {
            for (PIP_ADAPTER_ADDRESSES p = aa; p; p = p->Next) {
                if (p->PhysicalAddressLength) {
                    char mac[64] = {0}; int o = 0;
                    for (ULONG i = 0; i < p->PhysicalAddressLength && o < 60; i++)
                        o += snprintf(mac + o, sizeof(mac) - o, "%02X%s", p->PhysicalAddress[i],
                                      i + 1 < p->PhysicalAddressLength ? "-" : "");
                    printf("  网卡 MAC            : %s\n", mac);
                }
            }
        }
        HeapFree(GetProcessHeap(), 0, aa);
    }

    line("用户操作 userops");
    {
        if (OpenClipboard(NULL)) {
            HANDLE h = GetClipboardData(CF_TEXT);
            if (h) {
                char* s = (char*)GlobalLock(h);
                if (s) printf("  剪贴板 (CF_TEXT)    : 可读, 前 32 字节: \"%.32s\"\n", s);
                GlobalUnlock(h);
            } else printf("  剪贴板 (CF_TEXT)    : 无数据或被拦截\n");
            CloseClipboard();
        } else printf("  剪贴板              : 打开失败\n");
        HWND fw = GetForegroundWindow();
        char title[512] = {0};
        if (fw) { GetWindowTextA(fw, title, 512); printf("  前台窗口            : [%s]\n", title); }
        else printf("  前台窗口            : (NULL 或被拦截)\n");
        SHORT k = GetAsyncKeyState(VK_SPACE);
        printf("  GetAsyncKeyState    : 0x%04X\n", (unsigned short)k);
    }

    line("枚举 enumeration / WMI");
    {
        CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32 pe = {0}; pe.dwSize = sizeof(pe); DWORD cnt = 0;
            if (Process32First(snap, &pe)) {
                printf("  进程样例            : %s", pe.szExeFile);
                do { cnt++; if (cnt == 2 || cnt == 3) printf(", %s", pe.szExeFile); } while (Process32Next(snap, &pe));
                printf("\n");
            }
            CloseHandle(snap);
            printf("  进程枚举            : %lu 个\n", (unsigned long)cnt);
        }
        const CLSID cWbemLocator = {0x4590f811,0x1d3a,0x11d0,{0x89,0x1f,0x00,0xaa,0x00,0x4b,0x2e,0x24}};
        const IID   iWbemLocator = {0xdcb12c2c,0x981f,0x11d0,{0xa8,0xac,0x00,0xc0,0x4f,0xd5,0x8f,0xe0}};
        void* pWbem = NULL;
        HRESULT hr = CoCreateInstance(&cWbemLocator, NULL, CLSCTX_INPROC_SERVER, &iWbemLocator, &pWbem);
        printf("  WMI CoCreateInstance: hr=0x%08lX %s\n",
               (unsigned long)hr, hr == 0 ? "(成功,可继续查 WMI)" : "(被拒绝/断路)");
    }

    printf("\n== 报告结束: 以上即一个普通程序「裸奔」时可读取的信息 ==\n");
    return 0;
}
