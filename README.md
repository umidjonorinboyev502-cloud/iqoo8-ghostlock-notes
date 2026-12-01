# iQOO 8 (PD2136) GhostLock 研究报告

> CVE-2026-43499 在 vivo iQOO 8 上的实测记录：**到 Permissive 为止，未取得 root**。
> 本文记录完整的成功路径、可写内存页地图、以及被 EL2 Hypervisor 阻断的确切位置，
> 供后续适配参考。

---

## 环境

| 项 | 值 |
|---|---|
| 设备 | vivo iQOO 8（PD2136 / V2136A，高通 SM8350） |
| 系统 | Android 11 / OriginOS |
| 内核 | `5.4.281-qgki-gad0fbbd87c1a`（非 GKI，pre-5.10） |
| Bootloader | 锁着（vivo 不提供解锁） |
| SELinux | Enforcing |

---

## 一、结论

```
✅ 能稳定把 selinux_state.enforcing 写成 0（Permissive）
❌ 不能写 .data / .bss 深处的任何变量
❌ 因此无法建立读通道拿 task_struct，也就无法改 cred
```

**根因**：vivo 在这台机器上用 EL2 Hypervisor（`hypvm.mbn`）把 `.data`/`.bss` 的绝大部分页面
设成只读。而 GhostLock 的 8 字节写原语有一个隐藏约束——**写入的值会被内核当指针再解引用写一次**，
所以目标值必须是可写地址。可写页只有三页，里面没有 task_struct。

---

## 二、稳定复现 Permissive

```sh
# 环境
KERNEL_SRC=5.4.281-qgki-gad0fbbd87c1a
SLIDE=$(gl281_v5 --leak-only | grep 'Text base' | awk '{print $NF}')
# slide = text_base - 0xffffffc010080000，必须 2MB 对齐

# 运行
./pr_v28b $SLIDE hammer hijack shape2 benign nph=3 maxr=13
getenforce    # → Permissive
```

**要点**：

- `benign` 参数把 `WP_PRIO` 设成 139，配合 `nice=(tries&1)?18:19`，
  形成"一发早退、一发真打"的节流，显著降低撞上不该碰的东西的概率。
- 相 1 写 `saved_command_line`（本机失败），相 2 写 `selinux_state`（成功）。
- **每次开机只能跑一次**：`shape2` 依赖 `init_uts_ns` 的零洞，
  第一次跑就会把它写脏，第二次跑树下潜会读到自己上一轮写的值然后崩溃。
  要再跑，必须重启，或者换 `tg`（`0x118` / `0x120` / `0x130` / `0x140`，共 4 个可用）。

---

## 三、可写内存页地图（实测）

```
✅ 可写
   0xffffffc01292a000   ipv4_table / ipv4_net_table（struct ctl_table 数组）
   0xffffffc01292d000   init_uts_ns / argv_init / envp_init / init_signals
   0xffffffc012b18000   selinux_state

❌ 写就 panic（实测 3 次）
   0xffffffc01293d000   modprobe_path
   0xffffffc012a55000   ashmem_misc
   0xffffffc012b2b000   avenrun
   0xffffffc01292e000   init_task（读通道实验时崩）

❌ 天生只读（.rodata）
   ipv4_specific  @ 0x12214d60
```

**这个地图是本文最有价值的部分**——它告诉后来的适配者哪三页还能用。

---

## 四、两种写形状，能力完全不同

| 形状 | 机制 | 依赖 | 限制 |
|---|---|---|---|
| `shape2` | `rb_erase` 走 `parent == NULL` 分支，写 `root->rb_node`，随后 `rt_mutex_enqueue` 从目标下潜 | `*(T+0x08) == 0` 且 `*(T+0x40) == 0` | **只能打零区**，打完即脏 |
| `v[]` | `rb_erase` 走 `parent != NULL` 分支，写 `*(P+8) = C` | `C` 必须可写 | **`C` 会被二次解引用写**，所以只能是可写地址 |

**`shape2` 适合相0 泄漏 S；`v[]` 适合后续写目标。两条路都不依赖对方的零洞。**

---

## 五、tcp_mem 读通道（成立但受限）

```
ipv4_table = 0xffffffc01292a1f8
[4] tcp_mem @ 0xffffffc01292a2f8   maxlen=24  mode=0644
    .data 字段 @ 0xffffffc01292a300
```

写 `*(0x1292a300) = 目标 - 8`，然后 `cat /proc/sys/net/ipv4/tcp_mem`，
内核把目标的 24 字节打出来。

**实测**：读 `init_uts_ns - 8` 返回 `0x756E694C... = "Linu"`，通道成立。

**但读 `init_task - 8` 直接 panic**——因为 `C = 0x1292e178` 落在只读页，
二次解引用写就炸。**读通道只能读那三个可写页，读不到 task_struct。**

---

## 六、确认不通的路径

| 路径 | 结论 |
|---|---|
| `saved_command_line`（cmdline 读窗口） | 32 发全败，页不可写 |
| `modprobe_path = /data/local/tmp/x` | 页只读，写就 panic |
| `ashmem_misc.fops` 劫持 | 同上；且参考实现推荐把伪 fops 放 sk_buff 数据区，不放栈 |
| `avenrun`（loadavg 读窗口） | 页只读 |
| net 栈函数指针（`tcp_prot` / `udp_prot` / `raw_prot`） | `.data` 深处，同区域只读 |
| `ipv4_specific` | `.rodata`，天生只读 |

---

## 七、踩过的坑

| # | 坑 | 现象 | 教训 |
|---|---|---|---|
| 1 | 重复运行同一 `tg` | 第二次跑必崩 | `shape2` 的零洞写一次就脏，换 tg 或重启 |
| 2 | 漏 `benign` 参数 | 频繁 panic | `WP_PRIO=119` 每发都真打，撞概率翻倍 |
| 3 | `nice` 差 1 | 早退判据永不命中 | `(tries&1)?18:19` vs `?19:18` 决定第一次是 18 还是 19 |
| 4 | `LK_AVENRUN` 差 8（`0x660` vs `0x658`） | 写到 `avenrun[1]`，判据看 `[0]`；且污染 `loadavg` 让整机变卡 | 所有偏移必须从本机 `vmlinux.elf` 符号表取，不能抄别的机型 |
| 5 | `LK_LOGBUF_HOLE` 选错 | byte1≠0 打不出 Permissive；byte3=0 导致 `initialized=0` panic | 该值同时是写入 `selinux_state` 的内容，字节必须满足 `enforcing=0` 且 `initialized≠0` |
| 6 | `abs_after` 设太长（>1 秒） | load 高时 W 还没超时 main 就 punch → 打到真实 PI 锁 → `raw_spin_trylock` 死循环 | 幽灵成形依赖 W **先**超时返回，1 秒是对的 |
| 7 | load > 8 时跑 | 时序全乱 | 刚开机 5 分钟内不跑 |

---

## 八、为什么这条链在别的机型能通

PHQ110（OPPO，内核 5.4.254）：`.data` 可写范围大得多，没有 EL2 页保护。
它的链条是：

```
5 发读（tcp_mem 通道）→ 找到 task_struct → cred
5 发写 → 把 cred 里 5 个 capability 字段改成受控值
1 发写 → selinux_state.enforcing = 0（几秒的全局 permissive 窗口）
load_policy() → 装入策略增量（allow shell self capability ...）
setresuid(0,0,0) → selinuxfs 写回 enforcing=1
fork rootd → 抽象 unix socket
```

**关键差异**：它能读到堆上的 `task_struct`，我们读不到。

---

## 九、给后来者

如果你在另一台 5.4.x vivo 机器上做这件事：

1. **先测 `.data` 可写范围**。写 `modprobe_path` 是最快的探针（写崩 = 那页只读）。
2. **不要抄偏移**。同版本号不同 build，`init_task` / `ashmem_misc` / `saved_command_line` / `avenrun` 全会变。
3. **注意 `C` 的二次解引用**。`v[]` 的写入值不是任意的，它会被当指针再写一次。
4. **`shape2` 的零洞只能用一次**，这是"一次开机一发"的真正原因。
5. **负载 > 8 不要跑**，时序全乱。

---

## 参考

- [Futex PI UAF to Pipe Physical R/W and Workqueue Execution](https://hacktricks.wiki/binary-exploitation/linux-kernel-exploitation/futex-pi-uaf-pipe-buffer-workqueue-usermodehelper.html)
- [mobilehackinglab/ghostlock-a17](https://github.com/mobilehackinglab/ghostlock-a17) — Samsung A17 完整移植
- [hybLOVE/iqoo-temp-root](https://github.com/hyblove/iqoo-temp-root) — vivo/iQOO 临时 root 工具箱
- [Mobile Hacking Lab — GhostLock: Root Shell on the Samsung Galaxy A17](https://mobilehackinglab.com/blog/cve-2026-43499-ghostlock-a17-root-shell)

---

## 免责

本文仅记录在**自己拥有**的设备上的研究过程，不构成任何形式的建议。
所有操作都在本地内存中进行，不修改任何分区，重启即恢复。
