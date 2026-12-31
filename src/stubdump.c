#include <windows.h>
#include <stdio.h>
int main(void){
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    const char* names[] = {"NtQueryInformationProcess","NtQuerySystemInformation"};
    for (int i=0;i<2;i++){
        BYTE* p = (BYTE*)GetProcAddress(nt, names[i]);
        printf("%s @ %p: ", names[i], p);
        for (int k=0;k<24;k++) printf("%02X ", p[k]);
        printf("\n");
    }
    return 0;
}