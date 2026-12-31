/* localetest.c - 逐步骤定位 locale 组哪个 hook stub 崩溃 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char** argv)
{
    int step = argc > 1 ? atoi(argv[1]) : 0;
    printf("step=%d begin\n", step); fflush(stdout);
    WCHAR b[128]; int r;
    if (step == 0) { r = GetUserDefaultLocaleName(b, 128); printf("  GetUserDefaultLocaleName ret=%d [%ws]\n", r, b); fflush(stdout); }
    if (step == 1) { LCID l = GetUserDefaultLCID(); printf("  GetUserDefaultLCID=0x%04X\n", (unsigned)l); fflush(stdout); }
    if (step == 2) { LANGID l = GetUserDefaultLangID(); printf("  GetUserDefaultLangID=0x%04X\n", (unsigned)l); fflush(stdout); }
    if (step == 3) { char a[256]; r = GetLocaleInfoA(LOCALE_USER_DEFAULT, LOCALE_SLANGUAGE, a, 256); printf("  GetLocaleInfoA ret=%d\n", r); fflush(stdout); }
    if (step == 4) { TIME_ZONE_INFORMATION tz; DWORD id = GetTimeZoneInformation(&tz); printf("  GetTimeZoneInformation id=%lu bias=%ld\n", (unsigned long)id, (long)tz.Bias); fflush(stdout); }
    if (step == 5) { DYNAMIC_TIME_ZONE_INFORMATION dz; DWORD id = GetDynamicTimeZoneInformation(&dz); printf("  GetDynamicTimeZoneInformation id=%lu key=[%ws]\n", (unsigned long)id, dz.TimeZoneKeyName); fflush(stdout); }
    if (step == 6) { LCID l = GetSystemDefaultLCID(); printf("  GetSystemDefaultLCID=0x%04X\n", (unsigned)l); fflush(stdout); }
    printf("step=%d done\n", step); fflush(stdout);
    return 0;
}
