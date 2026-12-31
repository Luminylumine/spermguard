/* child-test.c - 子进程传播测试父程序:CreateProcess 目标并等待 */
#include <windows.h>
#include <stdio.h>

int main(int argc, char** argv)
{
    if (argc < 2) { printf("usage: child-test.exe <target.exe> [args...]\n"); return 2; }
    char cmd[1024] = {0};
    strncpy(cmd, argv[1], 1000);
    for (int i = 2; i < argc; ++i) { strncat(cmd, " ", 2); strncat(cmd, argv[i], 500); }
    printf("[parent pid=%lu] CreateProcess: %s\n", (unsigned long)GetCurrentProcessId(), cmd);
    STARTUPINFOA si = {0}; si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {0};
    if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        printf("[parent] CreateProcess failed err=%lu\n", (unsigned long)GetLastError());
        return 1;
    }
    printf("[parent] child pid=%lu, waiting...\n", (unsigned long)pi.dwProcessId);
    WaitForSingleObject(pi.hProcess, 30000);
    DWORD code = 0; GetExitCodeProcess(pi.hProcess, &code);
    printf("[parent] child exit=%lu\n", (unsigned long)code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return 0;
}
