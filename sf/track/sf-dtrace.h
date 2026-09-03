/* track.dirty_trace 的逐轮脏页 trace 落盘格式 —— QEMU 写端与 sf-dirtytrace 读端共用。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/wire/src/dtrace.rs;
 * 重新生成:tools/sf/gen-headers.sh。smoke 的 trace-test 门重生成再 cmp。
 *
 * 文件 = [SfDtraceFileHdr][记录…],每条 = [SfDtraceRecHdr][n_pages × u32 稠密页号]。 */


#ifndef SF_DTRACE_WIRE_H
#define SF_DTRACE_WIRE_H

/**
 * 文件魔数 `"SFDTRACE"` 的小端 u64。**版本纪律**:格式变了就换 magic,旧 magic 硬拒。
 * 写成 u64 字面量而不是 `[u8; 8]` 或 `from_le_bytes`:cbindgen 出不了数组常量、也算不了
 * const fn,而 C 写端要的正是这个数;字面量与那八个字节的一致由下面的 const 断言钉住。
 */
#define SF_DTRACE_MAGIC 4990904633913525843

/**
 * 现行版本。
 */
#define SF_DTRACE_VERSION 1

/**
 * 手边没有节点的调用方(ring 满那条路)填这个 id。
 */
#define SF_DTRACE_NO_NODE 4294967295

/**
 * 这次 drain 是哪种轮界 —— 候选集的「下次 drain 前会被写」概率正是在这些点上跳变,
 * 所以预测器按它取条件、trace 按它切阶段(D55)。
 *
 * `src` / `dst` = 这次轮界**前 / 后**的基线节点 id:
 * `NONE` 原地一轮(回 active,或 ring 满的中途排空),`src == dst`;
 * `STEP` 正在建快照,`src` = 父节点、`dst` = 新节点将拿到的 id;
 * `JUMP` 跨节点恢复,`src` = 离开的节点、`dst` = 落到的节点。
 */
enum SfDrainEvent {
  SF_DRAIN_EVENT_NONE = 0,
  SF_DRAIN_EVENT_STEP = 1,
  SF_DRAIN_EVENT_JUMP = 2,
};
typedef uint32_t SfDrainEvent;

/**
 * 文件头(内存布局 == 文件布局)。
 */
typedef struct SfDtraceFileHdr {
  uint64_t magic;
  uint32_t version;
  uint32_t page_size;
  /**
   * 稠密页号空间的大小 = guest RAM 总页数,页号一律 `< total_pages`。
   */
  uint64_t total_pages;
} SfDtraceFileHdr;

/**
 * 一条记录的定长头,后面紧跟 `n_pages` 个 u32 页号。
 *
 * `n_cand` 是**内核**为这一轮报的候选集规模(探 D 位付探测代价的那批),留在记录里是为了
 * 让离线回放器每一轮都能和真跑的那次对账 —— 自证不上就是回放器错了,不是数据错了。
 */
typedef struct SfDtraceRecHdr {
  uint32_t round;
  /**
   * [`DrainEvent`] 的数值。
   */
  uint32_t event;
  uint32_t src_id;
  uint32_t dst_id;
  uint32_t n_cand;
  /**
   * 旧候选里探出来脏的个数(页号表的前一段)。
   */
  uint32_t out_n;
  /**
   * 本轮新进候选的个数,必脏(页号表的后一段)。
   */
  uint32_t new_count;
  /**
   * `= out_n + new_count`,跟在头后面的页号个数。
   */
  uint32_t n_pages;
} SfDtraceRecHdr;

#endif  /* SF_DTRACE_WIRE_H */
