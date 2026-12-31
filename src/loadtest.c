/* loadtest.c - 手动加载 hook.dll 定位 DllMain 失败原因 */
#include <windows.h>
#include <stdio.h>
int main(void)
{
    SetErrorMode(SEM_FAILCRITICALERRORS);
    HMODULE m = LoadLibraryA("D:\\software\\PermsGuard\\bin\\permsguard_hook.dll");
    DWORD e = GetLastError();
    printf("LoadLibrary=%p gle=%lu\n", m, (unsigned long)e);
    fflush(stdout);
    return m ? 0 : 1;
}
