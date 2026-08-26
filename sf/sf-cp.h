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
 * 「(VA,len) 写好了框架控制段,来读」—— 大块数据出境。发完裸 continue 正常收尾,不像 EXIT
 * 那样调用点不可达。
 */
#define SF_CP_OFFER 5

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
 * 什么时候会出现:从超时停车发起的 restore 把 vCPU 留在 checkpoint 的那发 `outl` 上
 * (它不在 I/O handler 里,没人替它补完 PIO),resume 于是**重新执行**那条 outl,而
 * `%eax` 里还烤着 restore baked 进去的 node id —— 这正是那种 restore 能走到下一条边界的
 * 原因。那个数是 node id 不是意图,所以引擎在这一格填本值,而不是把 node id 塞进一个
 * host 会按 `SF_CP_*` 解码的字段。
 */
#define SF_CP_INTENT_UNRECOGNIZED 255

#endif  /* SF_CP_WIRE_H */
