# PermsGuard M2 构建脚本(全部产物进 bin\,不删除任何文件)
$ErrorActionPreference = 'Stop'
$gcc  = 'D:\CLionToolchains\mingw64\bin\gcc.exe'
$root = 'D:\software\PermsGuard'
New-Item -ItemType Directory -Force -Path "$root\bin" | Out-Null

& $gcc -shared -O2 -static-libgcc -o "$root\bin\permsguard_hook.dll" "$root\src\hook.c" -lws2_32 -liphlpapi
if ($LASTEXITCODE -ne 0) { throw 'hook.dll build failed' }
& $gcc -O2 -o "$root\bin\permsguard-run.exe" "$root\src\run.c"
if ($LASTEXITCODE -ne 0) { throw 'run.exe build failed' }
& $gcc -O2 -o "$root\bin\rogue.exe" "$root\src\rogue.c" -liphlpapi -lws2_32 -lsecur32 -lole32
if ($LASTEXITCODE -ne 0) { throw 'rogue.exe build failed' }
& $gcc -O2 -o "$root\bin\attacker.exe" "$root\src\attacker.c" -liphlpapi -lws2_32 -lsecur32 -lole32
if ($LASTEXITCODE -ne 0) { throw 'attacker.exe build failed' }

Get-ChildItem "$root\bin" | Select-Object Name, Length, LastWriteTime | Format-Table -Auto | Out-String
