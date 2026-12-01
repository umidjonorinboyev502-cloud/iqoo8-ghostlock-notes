# iQOO8 GhostLock 攻坚记录 · 2026-12-01

设备：iQOO 8（PD2136 / V2136A）
内核：5.4.281-qgki-gad0fbbd87c1a
漏洞：CVE-2026-43499（GhostLock，futex PI 幽灵 → rb_erase 单次 8 字节写）
目标：临时 root（uid 0，重启失效）
结论：**到 Permissive 为止，拿不到 root**

---

## 一、今天验证成立的东西

### 1.1 稳定配置（唯一一个从不失手的组合）

```sh
rm -f /data/local/tmp/ghost_sen_state
./pr_v28b <slide> hammer hijack shape2 benign nph=3 maxr=13
```

- `pr_v28b` = `pn32.c` 编译，**1,843,592 字节**（与成功那次逐字节一致）
- 相1 写 `saved_command_line`（失败），相2 写 `selinux_state`（成功 → Permissive）
- `benign` 设 `WP_PRIO=139`，配合 `nice=(tries&1)?18:19` 实现"一半早退一半写"
- 实测：`EXIT=0`，`getenforce → Permissive`，设备不重启，网络正常

### 1.2 幽灵可以反复用，不需要重建

`rt_mutex_adjust_prio_chain` 在 `lock->owner == 0` 时走
`[9] if (!rt_mutex_owner(lock)) { ...; return 0; }`
**直接 return，不执行 `task->pi_blocked_on = NULL`**。

清 `pi_blocked_on` 只发生在 `try_to_take_rt_mutex` 成功那条路径（`0x3782f4: str xzr, [x19, #2368]`），我们不经过。

⇒ 只要每发 `sr_call` 重铺 payload，同一颗幽灵能一直用。

### 1.3 两种写形状，能力不同

| 形状 | 机制 | 依赖 | 能写哪 |
|---|---|---|---|
| `shape2` | `rb_erase` 走 parent=NULL + `rt_mutex_enqueue` 树下潜 | **T 附近 `*(T+8)` 和 `*(T+0x40)` 必须是 0** | 只能打零区（`init_uts_ns`） |
| `v[]` | `rb_erase` 走 parent 非 NULL 分支，只写 `*(P+8)` | **`C` 会被内核当指针二次解引用写 ⇒ C 必须是可写地址** | 任意"可写页" |

**关键**：`v[]` 的 `C` 不是"随便什么值"——它会被当地址再写一次。这是 PHQ110 文档明确写的，也是我们踩坑的根源。

### 1.4 可写页地图（实测）

```
✅ 可写:
   0xffffffc01292a000  ipv4_table + ipv4_net_table（ctl_table 数组）
   0xffffffc01292d000  init_uts_ns / argv_init / envp_init / init_signals
   0xffffffc012b18000  selinux_state

❌ 写就 panic（实测 3 次）:
   0xffffffc01293d000  modprobe_path
   0xffffffc012a55000  ashmem_misc
   0xffffffc012b2b000  avenrun
   0xffffffc01292e000  init_task（读通道实验时崩）

❌ 天生只读:
   ipv4_specific  @ 0x12214d60（在 .rodata）
```

### 1.5 tcp_mem 读通道成立，但只能读可写页

```c
ipv4_table = 0xffffffc01292a1f8
[4] tcp_mem @ 0xffffffc01292a2f8   maxlen=24  mode=0644
    .data 字段 @ 0xffffffc01292a300
```

写 `*(0x1292a300) = 目标-8`，然后 `cat /proc/sys/net/ipv4/tcp_mem`，
内核把目标的 24 字节打出来。

**实测成功**：读 `init_uts_ns-8` 返回 `8461816525014171839 = 0x756E694C... = "Linu"`。

**但读 `init_task-8` 直接 panic** —— 因为 `C = init_task-8 = 0x1292e178` 落在只读页，
第二次解引用写就炸了。

**⇒ 读通道只能读那三个可写页，读不到 task_struct。**

---

## 二、今天确认的死路

### 2.1 saved_command_line 写不进去

32 发全败，`[RD]` 每发读到的都是原始 cmdline。已排除：
- `__ro_after_init`（段范围 `[0x12228e70, 0x122db288)`，它不在内）
- `C` 的值（`LOGBUF_HOLE` / `uts+0x24` 两个变体都试过）
- 偏移错误（符号表读的，2MB 对齐验证过）

**真正原因**：`v[]` 的 `C` 必须可写，而 `cmdline` 那页的 `C` 候选都被二次写打死。

### 2.2 modprobe_path / ashmem_misc / avenrun 写就 panic

`.data` / `.bss` 深处全被 `hypvm.mbn`（Hypervisor/EL2）设成只读。

### 2.3 全量包里的固件

`vivo_recovery.zip`（6.7GB）里有：
- `hypvm.mbn` 3.7MB（EL2 Hypervisor，含 `Failed to remap region from EL2`、`IterateThroughPageTableEntries`）
- `xbl.elf` / `xbl_config.elf` / `abl.elf` / `tz.mbn`
- 证书里有 `vivo root gamma ANOTHER CA by loki`（vivo 工程测试证书链）

**这些是签名固件，改不了。**

### 2.4 net 栈函数指针也不可用

```
ipv4_specific  0x12214d60  → .rodata，天生只读
tcp_prot       0x12aa4230  → .data 深处，和 ashmem_misc 同区域（写就 panic）
udp_prot       0x12aa4768  → 同上
raw_prot       0x12aa4540  → 同上
```

---

## 三、踩过的坑（按代价排序）

| # | 坑 | 代价 | 教训 |
|---|---|---|---|
| 1 | 重复运行同一 tg | N 次 panic | `shape2` 的零洞写一次就脏，第二次树下潜读到自己写的 S → 崩 |
| 2 | 漏 `benign` 参数 | N 次 panic | `WP_PRIO=119` 每发都真打，撞上不该碰的东西概率翻倍 |
| 3 | 推错二进制 | 2 次 | `pr_v30` 两相都打 cmdline，永远拿不到 Permissive |
| 4 | load 高时跑 | 2 次 | `abs_after(1s)` 在 load 40 时不准，W 还在睡 main 就 punch → 打到真实 PI 锁 → `raw_spin_trylock` 死循环 |
| 5 | `LK_AVENRUN` 差 8 | 全天 | `0x660` 是 `avenrun[1]`，判据看 `[0]`，还污染 loadavg 让整机变卡 |
| 6 | `nice` 差 1 | 半天 | `(tries&1)?18:19` 决定第一次是 18 还是 19 |
| 7 | `LK_LOGBUF_HOLE` 字节 | 3 版 | byte1 必须是 0x00（enforcing=0），byte3 必须非 0（initialized≠0） |

---

## 四、文件清单

```
/sdcard/Download/DSH-Go/
├── 20261201_完整记录.md          ← 本文
├── 交接_20261201.md              ← 早期版
├── pr_v28b                        ← ★ 稳定版（= pn32.c，1843592 字节）
├── pr_rd                          ← 支持 addr= 的读通道版
├── pr_tcp                         ← 只写 ipv4_table[4].data
├── pr_fops                        ← 伪 fops 放 uts+0x10（未跑）
├── vivo_boot/
│   ├── boot.img 96M / dtbo.img 24M / vendor_boot.img 96M
│   ├── kernel_raw 43M
│   ├── vivo_recovery.zip 6.7G     ← 全量包
│   └── fw/                        ← 提取的固件（hypvm.mbn 等）
└── GhostLock/
    ├── CVE-2026-43499-phq110-root-main/   ← 同漏洞的其他机型实现（PHQ110, 5.4.254）
    └── cve-2026-98260-vivo-gki-research-main/

/root/workspace/
├── pn32.c ~ pn40.c               ← 各版本源码
├── vmlinux.elf                   ← 178705 符号
├── sysctl_net_ipv4.c             ← 上游 5.4（用于结构对照）
├── rtmutex_5.4.c / futex_5.4.c / signal_5.4.c
├── ghostlock-a17/                ← Samsung A17 参考实现
└── devlogs/                      ← 全部设备日志
```

---

## 五、下一步（如果继续）

### 5.1 优先级最高的未验证项

```
0x12840000 页（.data 开头，含 kptr_restrict @0x12849c10 和 perf_event_paranoid @0x1283fda8）
是否可写？
```

如果能写：
- `kptr_restrict = 0` → `/proc/kallsyms` 输出真实地址
- `perf_event_paranoid = -1` → 打开 perf

**但这两个都不直接给 root。**

### 5.2 需要换方向

```
A. 绕 hypvm（签名固件，没看到切入点）
B. 换漏洞（binder UAF / pipe page 覆盖，能在堆上操作）
C. 找 PHQ110 之外的同漏洞实现，看有没有别的机型适配了 5.4.281
```

### 5.3 如果只能到 Permissive，它能干什么

```
✓ 读 Enforcing 下读不到的 /proc 节点（/proc/sla、/proc/pem）
✗ /proc/pem 读了会崩（任务链表可能已被污染）
✗ 拿不到 root（Unix 权限还在）
✗ 不能 mount、不能 insmod、不能改 sysctl（都卡在 cap 上）
```

---

## 六、一句话总结

**GhostLock 在这台机器上的天花板是 Permissive，根因是 vivo 用 EL2 Hypervisor（`hypvm.mbn`）把 `.data`/`.bss` 深处锁成只读，而 exploit 的 8 字节写原语需要"目标指针本身可写"才能完成第二次解引用写。**

**这不是理解问题，是环境比 exploit 设计时假设的严。**
