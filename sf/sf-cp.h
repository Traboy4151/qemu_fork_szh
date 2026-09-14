/* CHECKPOINT 通道的命令字 —— guest→host 那一发 outl 的 eax(命令)与 ebx(参数)取值。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/layout/src/cp.rs;
 * 重新生成:tools/sf/gen-headers.sh。smoke 的 trace-test 门重生成再 cmp。 */


#ifndef SF_CP_WIRE_H
#define SF_CP_WIRE_H

/**
 * fw_cfg 的 0x510-0x51b 之后的空闲 I/O 口;microvm/pc 上无人用。
 */
#define SF_CP_PORT 1312

/**
 * 只要一个边界(channel 模式),不存不恢复。
 */
#define SF_CP_NOP 0

#define SF_CP_SNAPSHOT 1

#define SF_CP_RESTORE 2

/**
 * guest 干完了:QEMU 跑 exit hook 后 `exit(ebx)`。
 */
#define SF_CP_EXIT 3

/**
 * 「(VA,len) 写好了临时段引擎区,来读」—— 大块数据出境。发完裸 continue 正常收尾,不像 EXIT
 * 那样调用点不可达。
 */
#define SF_CP_OFFER 5

/**
 * 埋点:vCPU 线程就地打一行 `sf-mark:`(host 墙钟 / vCPU 线程 CPU / KVM 计数 / guest 时钟)后
 * 直接放行。**不是停点**:不经 gate、不交 host、不跑框架服务。标签骑 `%ebx`(id 那一格),
 * 不占 `%ecx` 的语义 id 空间(那只有 [`SITE_MAX`] 个位)。开关在 sf-shm 的 `MARK_ON_OFF`,
 * 关着时 guest 根本不发这一条。
 */
#define SF_CP_MARK 6

/**
 * **语义 id** 的值域(那一发 `outl` 的 `%ecx`)。id 是**实验层**的东西 —— 「guest 这次是从哪个
 * 陷出点掉出来的」;引擎不解释它的含义,只当整数用,id→SITE 名的映射住实验层。
 *
 * 骑在独立寄存器上而不是挤进意图字:意图与它的参数是引擎面(引擎解释),语义 id 是实验面
 * (引擎不解释),分开之后意图分派一字不动。**在寄存器而不是内存**是因为它不可能陈旧:身份
 * 与这次陷出同生共死 —— 放内存里,guest 从 A 跑到 B 忘了更新,host 读到 A,与「确实在 A」
 * 无法区分,而这个机制的价值全在抓这类落点漂移。
 *
 * `0` = 无语义 id(既是「这个点没盖过 id」也是 TCG 下的恒定值:那条路读不回寄存器)。
 */
#define SF_CP_SITE_NONE 0

/**
 * 可用 id 的上界(不含):`1..SITE_MAX` 合法。刻意小 —— gate 掩码是一个 u32,bit i = 点 i
 * 放行,所以 id 空间就是位号空间。越界不静默:两侧对 id 空间的理解不一致是构建错误,走
 * 未知意图那条同一条响亮死路。
 */
#define SF_CP_SITE_MAX 32

/**
 * 边界应答 `'c'` 的 payload 里,**意图**那一格的「这不是一个意图」取值。
 *
 * 到达路径:guest 往 0x520 写了一个不在本模块取值集里的数 —— 退役的编号 4、比 host 新的
 * guest 发出的编号、或者探针那种 `sf_gate_cmd=<任意数>` 的直驱。引擎对这类值的既定处置是
 * **当普通停点 park 下来交给 host**(不是拒绝),所以它得有个说得出口的报法:填本值,而不是
 * 把那个数塞进一个 host 会按 `SF_CP_*` 解码的字段。
 */
#define SF_CP_INTENT_UNRECOGNIZED 255

/**
 * 那一发 `outl %eax, %dx` 的**机器码与长度**。三方共用一份:guest 侧发它(C 的内联汇编、
 * Go 的 `OUTL`),host 侧在「把 vCPU 从这条指令上放过去」时要按它推进 RIP。
 *
 * 为什么 host 需要它:边界语境下的 restore 由 KVM 的 `complete_fast_pio_out` 替我们补完
 * PIO、顺带跳过这条指令;而**非边界语境**(超时停车上发起的 restore、cold-start)的 vCPU
 * 根本不在 I/O handler 里,没人替它补 —— 引擎必须自己推进 RIP,否则 resume 会**重新执行**
 * 这条 outl,凭空多出一条 guest 从没发起过的边界。
 *
 * 推进之前先按 [`OUTL_OPCODE`] 验一眼:汇编器要是哪天换了别的编码(带 `0x66` 前缀的形式、
 * 或 `outl %eax,$imm8` 的 `0xE7 imm8`),长度就不是 1 了 —— 验不过当场响亮地报,而不是
 * 按错的长度把 RIP 推到指令中间。
 */
#define SF_CP_OUTL_OPCODE 239

#define SF_CP_OUTL_LEN 1

#endif  /* SF_CP_WIRE_H */
