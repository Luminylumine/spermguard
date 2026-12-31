/* walk.c - 暴力定位 LDR 条目里 DllBase 的真实偏移 */
#include <windows.h>
#include <stdio.h>

typedef struct { BYTE pad[0x10]; LIST_ENTRY a; LIST_ENTRY b; LIST_ENTRY c; } PG_LDR_DATA;
typedef struct { BYTE pad[0x18]; PG_LDR_DATA* Ldr; } PG_PEB;

static void* get_peb(void)
{
    void* peb = NULL;
    __asm__ volatile ("mov %%gs:0x60, %0" : "=r"(peb));
    return peb;
}

int main(void)
{
    void* peb = get_peb();
    PG_PEB* p = (PG_PEB*)peb;
    PG_LDR_DATA* ldr = p->Ldr;
    printf("peb=%p ldr=%p\n", peb, (void*)ldr);

    LIST_ENTRY* heads[2] = { &ldr->a, &ldr->b };
    const char* hname[2] = { "ldr->a(+0x10)", "ldr->b(+0x20)" };
    const SIZE_T offs[] = { 0x00, 0x10, 0x20, 0x30, 0x40, 0x50 };

    for (int h = 0; h < 2; ++h) {
        printf("\n--- walk %s ---\n", hname[h]);
        LIST_ENTRY* head = heads[h];
        int i = 0;
        for (LIST_ENTRY* e = head->Flink; e && e != head && i < 6; e = e->Flink, ++i) {
            printf(" entry e=%p:", (void*)e);
            for (int k = 0; k < 6; ++k) {
                HMODULE base = (HMODULE)((BYTE*)e + offs[k]);
                char name[MAX_PATH] = {0};
                DWORD n = GetModuleFileNameA(base, name, MAX_PATH);
                if (n) {
                    const char* s = strrchr(name, '\\');
                    printf("  +0x%02llx=%s", (unsigned long long)offs[k], s ? s + 1 : name);
                }
            }
            printf("\n");
        }
    }
    return 0;
}
