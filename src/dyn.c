/* dyn.c - 动态解析调用(模拟 CLR P/Invoke 路径):GetProcAddress 后调用 */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    SetConsoleOutputCP(65001);
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    typedef DWORD (WINAPI *pfn_TZ)(void*);
    typedef DWORD (WINAPI *pfn_ENV)(LPCSTR, LPSTR, DWORD);
    pfn_TZ dtzi = (pfn_TZ)(void*)GetProcAddress(kb, "GetDynamicTimeZoneInformation");
    pfn_ENV env = (pfn_ENV)(void*)GetProcAddress(kb, "GetEnvironmentVariableA");

    char tz[256] = {0};
    static BYTE buf[512];
    if (dtzi) {
        DWORD r = dtzi(buf);
        wchar_t* sn = *(wchar_t**)(buf + 0x2B4);   /* DYNAMIC_TIME_ZONE_INFORMATION.TimeZoneKeyName offset */
        if (sn) WideCharToMultiByte(CP_UTF8, 0, sn, -1, tz, 255, NULL, NULL);
        printf("GetDynamicTimeZoneInformation -> %s\n", tz);
    }
    char v[128] = {0};
    if (env) { env("USERNAME", v, 128); printf("GetEnvironmentVariableA(USERNAME) -> %s\n", v); }
    return 0;
}
