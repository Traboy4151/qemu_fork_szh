/* `.sfstk` 采样文件容器(SFSTACKA)的 wire 定义 —— QEMU 写端与 sf-symbolize 读端共用。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/wire/src/lib.rs;
 * 重新生成:tools/sf/wire/gen-header.sh。smoke 的 trace-test 门重生成再 cmp。
 *
 * 文件 = 文件头 + 变长记录流(每条一个 struct kvm_sf_stack_sample,按它自带的 len 步进)
 * + 可选尾部 + 可选身份段。记录体本身住 uapi(见 linux/kvm_sf.h),这里只有容器。 */


#ifndef SF_STACKS_WIRE_H
#define SF_STACKS_WIRE_H

/* cbindgen 导不出字节串常量,三个 magic 手写在 cbindgen-stacks.toml 的 after_includes 里;
 * wire crate 一条单测把它们钉在 Rust 侧的 STACK_FILE_*_MAGIC 上。三个都是**不带 NUL 的
 * 8 字节**,写端 memcpy 恒取 sizeof(magic)。 */
#define SF_STACK_FILE_MAGIC "SFSTACKA"
#define SF_STACK_FILE_TRAILER_MAGIC "SFSTKEND"
#define SF_STACK_FILE_IDENT_MAGIC "SFIDENT2"


/**
 * 文件头 32 B。
 */
typedef struct SfStackFileHdr {
  /**
   * [`STACK_FILE_MAGIC`],不带 NUL 结尾语义(8 字节全是内容)。
   */
  char magic[8];
  /**
   * 记录的**固定部**字节数(`sizeof(struct kvm_sf_stack_sample)`)—— 记录是变长的,读端按
   * 每条自带的 `len` 步进,这个字段说的是「接下来要读的那个头是不是我认的尺寸」。
   */
  uint32_t rec_bytes;
  /**
   * 内核被告知走查几帧。
   */
  uint32_t max_frames;
  /**
   * `KVM_SF_PERF_ARM` 那一刻的裸 `rdtsc()` —— 每条记录 `tsc_wall` 的基线。
   */
  uint64_t arm_tsc_wall;
  /**
   * host TSC 频率,把 `tsc_wall`/`cyc_guest` 的差折成时间,不写死常数。
   */
  uint32_t tsc_khz;
  /**
   * 恒 0;把文件头凑满 32 字节。
   */
  uint32_t pad;
} SfStackFileHdr;

/**
 * 尾部 40 B:退出时的终值,好让自洽校验不必再问一次活的 ioctl。
 */
typedef struct SfStackFileTrailer {
  /**
   * [`STACK_FILE_TRAILER_MAGIC`]。
   */
  char magic[8];
  uint64_t end_tsc_wall;
  /**
   * 逐 vCPU 累加的 guest 执行周期总和。
   */
  uint64_t end_cyc_guest;
  uint64_t taken;
  uint64_t dropped;
} SfStackFileTrailer;

/**
 * 身份段头,后面跟着 `count` 条 `kvm_sf_ident`。记录里的 `ident` 直接是这个数组的下标,
 * 槽 0 保留给「未知」。
 */
typedef struct SfStackFileIdentHdr {
  /**
   * [`STACK_FILE_IDENT_MAGIC`]。
   */
  char magic[8];
  /**
   * 后面跟着几条。
   */
  uint32_t count;
  /**
   * `sizeof(struct kvm_sf_ident)`。
   */
  uint32_t entry_bytes;
} SfStackFileIdentHdr;

#endif  /* SF_STACKS_WIRE_H */
