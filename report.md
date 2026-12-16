仅包含实现（implementation）层面。

1. 通用 [`drng.c`](hash-12/Iphe/Implementations/Reference_Implementation/Iphe-Parameterized/drng.c)
中的 `LSHIFT` 宏 (line 36)：

```C
#define L_SHIFT(a, n) ((a) << (n) | ((a) & 0xFFFFFFFF) >> (32 - (n)))
```

- 宏的右移部分用了 `32 - n`。当 `n == 0` 时，它会对一个 32 位 `unsigned int` 执行 `>> 32`，
触发 C 的 Undefined Behavior。

复现：

```bash
cd hash-18/Megascon/Implementations/Reference_Implementation/MEGASCON-Parameterized
make kat-short-test
```

2. Megascon 的 ReferenceImplementation 的 memory leak 和 UB：

以 [-1024](hash-18/Megascon/Implementations/Reference_Implementation/MEGASCON-1024)
为例，`malloc` 的内存均没有 `free`。

Memory leak 复现（以 -1024 为例）：

```bash
cd hash-18/Megascon/Implementations/Reference_Implementation/MEGASCON-1024
make kat-test
```

UB 复现: TODO
