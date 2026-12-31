/* wifi-test.c - 验证 WlanGetAvailableNetworkList / BSS 列表在 PermsGuard 下的可见性 */
#include <windows.h>
#include <stdio.h>

typedef DWORD (WINAPI *pfn_Open)(DWORD, void*, DWORD*, void*);
typedef DWORD (WINAPI *pfn_Enum)(HANDLE, void*, void*);
typedef DWORD (WINAPI *pfn_Avail)(HANDLE, const void*, DWORD, void*, void*);
typedef void  (WINAPI *pfn_Free)(void*);
typedef DWORD (WINAPI *pfn_Close)(HANDLE, void*);

int main(void)
{
    HMODULE m = LoadLibraryA("wlanapi.dll");
    if (!m) { printf("wlanapi.dll 不可用\n"); return 1; }
    pfn_Open  open_  = (pfn_Open)(void*)GetProcAddress(m, "WlanOpenHandle");
    pfn_Enum  enum_  = (pfn_Enum)(void*)GetProcAddress(m, "WlanEnumInterfaces");
    pfn_Avail avail = (pfn_Avail)(void*)GetProcAddress(m, "WlanGetAvailableNetworkList");
    pfn_Free  freem  = (pfn_Free)(void*)GetProcAddress(m, "WlanFreeMemory");
    pfn_Close close_ = (pfn_Close)(void*)GetProcAddress(m, "WlanCloseHandle");
    if (!open_ || !enum_ || !avail) { printf("wlanapi 导出缺失\n"); return 1; }

    DWORD neg = 0; HANDLE h = NULL;
    DWORD r1 = open_(2, NULL, &neg, &h);
    if (r1 != 0) { printf("WlanOpenHandle hr=%lu\n", (unsigned long)r1); return 1; }

    void* ilist = NULL;
    DWORD r2 = enum_(h, NULL, &ilist);
    DWORD ifn = (r2 == 0 && ilist) ? *(DWORD*)ilist : 0;
    printf("WlanEnumInterfaces    : hr=%lu, WLAN 接口数=%lu\n", (unsigned long)r2, (unsigned long)ifn);

    void* nlist = NULL;
    DWORD r3 = avail(h, NULL, 3, NULL, &nlist);
    DWORD nn = (r3 == 0 && nlist) ? *(DWORD*)nlist : 0;
    printf("WlanGetAvailableNetworkList: hr=%lu, 可见 SSID 数=%lu%s\n",
           (unsigned long)r3, (unsigned long)nn,
           (r3 == 1062) ? "  <- 已被 PermsGuard 拦截(服务未激活假象)" : "");
    if (freem && ilist) freem(ilist);
    if (freem && nlist) freem(nlist);
    if (close_) close_(h, NULL);
    return 0;
}
