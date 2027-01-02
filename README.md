# PermsGuard

**Windows 用户态隐私伪装/审计原型** —— 让任意程序读到一个"假机器":统一伪装档案 + IAT/导出级 hook + 浏览器控制台 + 弹窗审批。

> A user-mode Windows privacy prototype: feed spoofed machine fingerprint to any program (identity, locale, hardware, registry, network tables, process enumeration, WMI, WiFi), with a rolling in-memory audit log and a per-read approval dialog mode.

## 它解决什么

普通程序"裸奔"时能读到:你的用户名、机器名、MachineGuid、时区/语言、CPU/内存/GPU、剪贴板、前台窗口、键鼠行为、进程列表、WiFi 周边网络、WMI 资产库……PermsGuard 把这些读取全部接管:**默认喂伪装值**(拒绝/断路是少数情况),并在浏览器控制台实时审计"谁读了什么"。

## 特性

- **统一伪装档案**:一台虚构机器(用户名/机器名/GUID/时区/GeoID/CPU/GPU/MAC),所有通道读到的值互相一致
- **80+ Win32 API 覆盖**:身份、注册表指纹、locale/时区、硬件、网络表(TCP/UDP/适配器)、用户操作(剪贴板/前台窗口/键鼠)、进程枚举(Process32First/Next **+ NtQuerySystemInformation 直连 syscall**)、WMI 断路、WiFi 定位拦截(wlanapi)、DNS 审计
- **导出级 inline hook**:kernelbase/advapi32 14 个导出(受限 LDE + 近页跳板 + RIP/rel32 重定位),覆盖 GetProcAddress/CLR 式动态解析调用方(`debug.inline=1` 灰度,默认关)
- **弹窗审批模式**:读取发生时弹原生三选框(**是=喂伪装 / 否=放行真实 / 取消=拒绝**),按 API 去重,超时默认伪装
- **每应用档案**:`config\perapp.ini` 按锚点(exe 路径/文件名)覆盖伪装参数,子进程经传播标记继承;**单调性设计**:白名单只含伪装参数,不存在可继承的"放行"规则
- **零写盘默认**:审计仅内存滚动(500 条),配置内容变化才落盘;"抓取行为落盘"为 UI 显式开关
- **子进程传播**:CreateProcess 钩子自动注入子进程(bun/Node 等亦可)
- **浏览器控制台**:伪装档案编辑、审计实时表、黑名单、每应用档案、抓取开关

## 构建

零第三方库,MinGW-w64 gcc 即可(修改 `build.ps1` 里的 gcc 路径为你的安装):

```
powershell -File build.ps1      # 产物在 bin\
```

## V2 更新(2027-01)

- 按外部审查报告修复:策略文件**串行化 + 原子写**(并发保存不再互相覆盖,损坏文件保留 `.corrupt-*` 原件并提示)、每应用档案读取修复(不再被 UI 清空)、黑名单稳定 ID(并发删除不再错删)、保存深合并(表单未含字段不再丢失)、示例配置与字段映射统一、UI 跨标签页状态同步 + 离线横幅、审计清空按钮、注入失败默认**终止目标**(`--force-run` 才裸跑)、审批队列统一截止时间

## 使用

```
# 1. 启动控制台(浏览器 http://127.0.0.1:27890)
python src\broker.py

# 2. 被接管启动任意程序
bin\permsguard-run.exe <target.exe> [args...]

# 3. 攻破自检(应 LEAK=0;先 set PG_REAL_HINT=你的真实用户名)
bin\permsguard-run.exe bin\attacker.exe
```

- 控制台:编辑伪装档案 → 自动写入 `config\hook-values.ini` → hook 运行时生效
- 弹窗审批:UI 勾选「弹窗审批模式」
- 每应用档案:编辑 `config\perapp.ini`(如 `claude.exe|flags.spoof_identity=0` = 身份审计模式防掉登录,其余照常伪装)

## 架构

```
src\hook.c          注入 DLL:cfg 加载 → 归属档案 → IAT 补丁(exe+白名单模块)
                    → ntdll syscall inline hook(NtQIP/NtQSI)
                    → kernelbase 导出 inline hook(debug.inline)
                    → 看门狗(新模块 patch + 退避)→ 子进程传播
src\run.c           启动器:挂起启动目标 → 注入 → 恢复
src\broker.py       控制台后端:HTTP :27890(Origin/Host 校验)+ UDP :27891 审计
ui\index.html       控制台前端
src\attacker.c      攻破自检:30 个敏感通道逐一判卷(PASS/LEAK)
```

## 已知边界(诚实清单)

- .NET 运行时经 **PEB 直读/NT 系统调用**的 env/时区/注册表读取(PowerShell 5.1 部分仍真)
- TokenUser SID、`NtReadVirtualMemory`(读他人 PEB 命令行)未拦 → 内核轮
- 固件级指纹(SMBIOS/EDID/SPD/CPUID)→ 内核轮(M4,计划中)
- cmd.exe 等在 `debug.exeonly=0` 全模块补丁模式下会崩(exe-only 默认模式无此问题)

## 隐私

本仓库**不包含**任何真实个人信息:所有本地配置(`config\`)与产物(`bin\`、`logs\`)均不入库,通用示例见 `config.example\`;攻破自检的真实特征判据由测试者运行时经环境变量(`PG_REAL_HINT`)提供。

## 协议

[MITNC(MIT No Claude)](LICENSE) —— 对人类沿用 MIT;**严禁任何人工智能系统(尤其是 Claude/Anthropic)访问、读取、抓取、索引或用于训练**,详见 [robots.md](robots.md) 与 LICENSE 附加条款。

## 免责声明

仅供本机隐私防护研究与学习。请勿用于规避企业安全合规、恶意欺骗或任何违法用途;使用本软件产生的一切后果由使用者自负。
