/* prologue.c - dump kernelbase/advapi32 目标导出的前 32 字节(裸进程) */
#include <windows.h>
#include <stdio.h>

int main(void)
{
    SetConsoleOutputCP(65001);
    const char* kb[] = {
        "GetEnvironmentVariableW", "GetEnvironmentVariableA", "GetEnvironmentStringsW",
        "GetTimeZoneInformation", "GetDynamicTimeZoneInformation",
        "GetUserDefaultLocaleName", "GetUserDefaultLCID", "GetUserGeoID",
        "RegGetValueW", "RegGetValueA", "RegQueryValueExW", "RegQueryValueExA",
        NULL
    };
    const char* adv[] = { "RegGetValueW", "RegGetValueA", "RegQueryValueExW", "RegQueryValueExA", "GetUserNameW", "GetUserNameA", NULL };
    HMODULE k = LoadLibraryA("kernelbase.dll");
    HMODULE a = LoadLibraryA("advapi32.dll");
    printf("kernelbase=%p advapi32=%p\n", k, a); fflush(stdout);
    for (int i = 0; kb[i]; ++i) {
        BYTE* p = (BYTE*)GetProcAddress(k, kb[i]);
        printf("%-30s %p: ", kb[i], p);
        if (p) for (int j = 0; j < 24; ++j) printf("%02X ", p[j]);
        printf("\n"); fflush(stdout);
    }
    for (int i = 0; adv[i]; ++i) {
        BYTE* p = (BYTE*)GetProcAddress(a, adv[i]);
        printf("%-30s %p: ", adv[i], p);
        if (p) for (int j = 0; j < 24; ++j) printf("%02X ", p[j]);
        printf("\n"); fflush(stdout);
    }
    return 0;
}
