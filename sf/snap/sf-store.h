/* 一个 RAM store(`nodes/<id>.ram`)的盘上头与索引 —— QEMU 写端与 snaptree 读端共用。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/wire/src/store.rs;
 * 重新生成:tools/sf/gen-headers.sh。smoke 的 trace-test 门重生成再 cmp。
 *
 * 文件 = [hdr][page_of: n_pages × u32,升序][pad -> 页][data: n_pages × 页]。索引起点 =
 * ROUND_UP(sizeof(SfStoreHdr), 8) —— 算式两边各写一遍,数字一份都不写。 */


#ifndef SF_STORE_WIRE_H
#define SF_STORE_WIRE_H

/**
 * 头魔数 `"SFRT"`。
 */
#define SF_STORE_MAGIC 1397117524

/**
 * 现行版本:索引项 = u32 稠密页号(块登记序平铺,块 0 = `microvm.ram` 占前 4 GiB/4 KiB 个号,
 * 之后是 ROM 那几块)。引擎写这一版,也只认这一版(`sf_ramstore_open_file` 硬拒别的)。
 */
#define SF_STORE_VERSION 2

/**
 * 旧版本:索引项 = u64 页键(高 24 位块号 | 低 40 位块内页号)。**只有 Rust 读端认它**:
 * 大盘上的存量树还是这一版(`/data/nvme2/db2/stalefuzz/attr0713/` 下的 `fills`、`tscscan` 等
 * 共 415 份节点文件,现行 v2 的 21 份),显微镜要能打开它们。
 */
#define SF_STORE_VERSION_V1 1

/**
 * 非 root store 的盘上头(内存布局 == 文件布局)。`crc32c` 覆盖头之后的全部字节。
 */
typedef struct SfStoreHdr {
  uint32_t magic;
  uint32_t version;
  uint32_t n_pages;
  uint32_t page_size;
  uint32_t crc32c;
} SfStoreHdr;







#endif  /* SF_STORE_WIRE_H */
