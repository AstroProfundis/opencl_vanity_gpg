# opencl_vanity_gpg

使用 GPU（OpenCL）快速生成带有“靓号”的 PGP 密钥！

“靓号”指的是带有连号等特定格式的密钥指纹或 ID（例如以 `77777777` 结尾），具体介绍和生成原理请参见：

- [一位 PGP 进步青年的科学算号实践](https://www.douban.com/note/763978955/)
- [某科学的 PGP 算号指南](https://blog.dejavu.moe/posts/the-scientific-vanity-pgp-counting-guide/)

![](https://github.com/user-attachments/assets/e6364d93-fffe-4fcd-9857-b70155e6f476)

简单来说，密钥指纹是密钥生效时间和公钥内容的 SHA-1，通过不断生成密钥和修改时间（成本更低）的暴力遍历方式找到“靓号”。

> [!TIP]
>
> 姊妹项目：使用 WebGL 实现的网页版 [TransparentLC/webgl-vanity-gpg](https://github.com/TransparentLC/webgl-vanity-gpg)
>
> 实际上这个项目也可以当成是它的“锈化”版…\_φ(･ω･` )

目前最好的同类工具是使用 CPU 的 [RedL0tus/VanityGPG](https://github.com/RedL0tus/VanityGPG) 和使用 GPU（CUDA）的 [cuihaoleo/gpg-fingerprint-filter-gpu](https://github.com/cuihaoleo/gpg-fingerprint-filter-gpu)。这个项目是使用 GPU（OpenCL）实现的，优点当然是开箱即用了。

GitHub Actions 有自动编译好的二进制文件。

> [!NOTE]
>
> 如果你生成了指纹以 `00000000` 结尾的私钥，由于 GnuPG 的一个 bug，它们将无法正常显示信任等级，但是仍然可以使用。相关讨论见 [Issue #5](https://github.com/TransparentLC/opencl_vanity_gpg/issues/5)。

# 使用方法

```console
$ opencl_vanity_gpg -h
Usage: opencl_vanity_gpg [OPTIONS]

Options:
  -c, --cipher-suite <CIPHER_SUITE>
          Cipher suite of the vanity key
          ed25519, ecdsa-****, rsa****, ed25519-rfc9580 => Primary key
          cv25519,  ecdh-****,          x25519-rfc9580  => Subkey
          *-rfc9580 use the native RFC 9580 algorithms, which GnuPG 2.4 cannot import:
          they are for RFC 9580 implementations such as Sequoia.
          Use gpg CLI for further editing of the key. [default: ed25519] [possible values: ed25519, cv25519, rsa2048, rsa3072, rsa4096, ecdh-p256, ecdh-p384, ecdh-p521, ecdsa-p256, ecdsa-p384, ecdsa-p521, ed25519-rfc9580, x25519-rfc9580]
  -u, --user-id <USER_ID>
          OpenPGP compatible user ID [default: "Dummy <dummy@example.com>"]
  -p, --pattern <PATTERN>
          A pattern less than 40 chars for matching fingerprints
          Can be given multiple times to match any of the patterns
          > Format:
          * 0-9A-F are fixed, G-Z are wildcards
          * Other chars will be ignored
          * Case insensitive
          > Example:
          * 11XXXX** may output a fingerprint ends with 11222234 or 11AAAABF
          * 11XXYYZZ may output a fingerprint ends with 11223344 or 11AABBCC
          * -p 1111 -p 2222 may output a fingerprint ends with 1111 or 2222
      --min-rarity <MIN_RARITY>
          Also accept fingerprints at least this rare, whether or not they match a pattern
          Rarity is in hex digits: 8 is as unlikely as a pattern of 8 fixed digits
          It is the most unlikely of these regularities over all 40 digits:
          * lag-1: adjacent equal digits, e.g. runs like AAAA
          * lag-2: equal digits two apart, e.g. ABABAB
          * coincidences: equal digit pairs anywhere, i.e. few distinct digits used
          * tail-1..8: last digits repeating with that period, e.g. ...AAAA or ...739739
  -f, --filter <FILTER>
          OpenCL kernel function for uint h[5] for matching fingerprints
          Ignore the patterns and min rarity, and no estimate is given if this has been set
          > Example:
          * (h[4] & 0xFFFF)     == 0x1234     outputs a fingerprint ends with 1234
          * (h[0] & 0xFFFF0000) == 0xABCD0000 outputs a fingerprint starts with ABCD
  -o, --output <OUTPUT>
          The dir where the vanity keys are saved
  -d, --device <DEVICE>
          Device ID to use, see --list-device
          Can be given multiple times to use multiple devices
  -t, --thread <THREAD>
          Adjust it to maximum your device's usage
  -i, --iteration <ITERATION>
          Adjust it to maximum your device's usage [default: 512]
      --cpu-threads <CPU_THREADS>
          Number of CPU threads generating keys for the devices
          Defaults to half of the logical CPUs, at least 1
      --timeout <TIMEOUT>
          Exit after a specified time in seconds
      --oneshot
          Exit after getting a vanity key
      --no-progress
          Don't print progress
      --no-secret-key-logging
          Don't print armored secret key
      --list-device
          Show available OpenCL devices then exit
      --future-timestamp
          Generate keys with future timestamps instead of past timestamps
          When true: search from start_timestamp forward in time (start_timestamp + 0 to max_time_range)
          When false: search from start_timestamp backward in time (start_timestamp - max_time_range to start_timestamp - 0)
      --start-timestamp <START_TIMESTAMP>
          Custom timestamp to start searching from (Unix timestamp)
          This is the base time point from which the search begins
          If not specified, uses current time as the starting point
          Example: 1640995200 (Jan 1, 2022 00:00:00 UTC)
      --max-time-range <MAX_TIME_RANGE>
          Maximum time range to search in seconds
          future_timestamp =  true: search from start_timestamp to (start_timestamp + max_time_range)
          future_timestamp = false: search from (start_timestamp - max_time_range) to start_timestamp
  -h, --help
          Print help
  -V, --version
          Print version

$ opencl_vanity_gpg -p 11XXYYZZ --oneshot -t 65536 --cpu-threads 1
[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg] Starting search from 2026-12-10T07:39:51Z and going backward in time
[2026-12-10T07:39:51Z WARN  opencl_vanity_gpg] No output dir given. Generated vanity keys will not be saved.
[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg] Using base timestamp: 1796888391 (2026-12-10T07:39:51Z)
[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg] Worker #0 using device: gfx1103
[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg] Generating keys on 1 threads
[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg::utils::vanity_key] Get a vanity key: 
-----BEGIN PGP PRIVATE KEY BLOCK-----

xVgEaSNkExYJKwYBBAHaRw8BAQdANx9T23rQwLBoO7KGlOFJAunDpbgyT5TVqdnu
l68KyaEAAQDYakjnBS7b3DWzDyNggo1H5lkrQiVtBmmqnqKegoADLA2SzRlEdW1t
eSA8ZHVtbXlAZXhhbXBsZS5jb20+wpEEExYIADkFAmkjZBMWIQTB8RougpSaqpnd
1doc17cJETOZ7gIbAwIeAQQLCQgHBRUKCQgLBRYCAwEAAScCGQEACgkQHNe3CREz
me6OXQEA9107CQ9N+XlNqvJCr6R4H34eYrRS47ozATNlWnKsEBEA/iFF/TS+T1+L
zrHyMZHfxQnvvOhEPb85f8YWwLXLF1sNx10EaSNkExIKKwYBBAGXVQEFAQEHQP+i
DIT9OgdKuaQ8TEKzP9FGOsOnq5d9FgeAc3AzVYhDAwEIBwAA/39i/rEXigdgf0qs
SH/3xNPtgXtiw/N1CAZOTUHyG8PAEVHCeAQYFggAIAUCaSNkEwIbDBYhBMHxGi6C
lJqqmd3V2hzXtwkRM5nuAAoJEBzXtwkRM5nu/cQA/AuUwJfPdLEPbHWmJ8eI30PO
Dl2OiEL+gAg6LydblQWKAQDphwXvc4LgALwjoclQsjYUcJqQe+8Si0zQkEJ6IF3Q
Aw==
=SbqK
-----END PGP PRIVATE KEY BLOCK-----

[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg::utils::vanity_key] Created at: 2025-11-23T19:44:19Z (1763927059)
[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg::utils::vanity_key] Fingerprint #0: C1F11A2E82949AAA99DDD5DA1CD7B709113399EE
[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg::utils::vanity_key] Fingerprint #1: E5465C35EBB13CD3795A241F010B61A6D0629547
[2026-12-10T07:39:51Z INFO  opencl_vanity_gpg] Hashed: 33.55M (32.00x) Time: 0.04s Speed: 925.46M hash/s
```

一个 Curve25519 的密钥由用来签名和认证的 Ed25519 主密钥和用来加密的 Cv25519 子密钥组成。VanityGPG [只能生成主密钥为“靓号”的密钥](https://github.com/RedL0tus/VanityGPG/issues/5)，而这个项目也可以生成子密钥为“靓号”的密钥（只需要添加参数 `-c cv25519` 即可）。对于其他 NISP P-\*\*\* 的椭圆曲线的密钥也是类似的。`ed25519-rfc9580` 和 `x25519-rfc9580` 使用 RFC 9580 原生的 Ed25519/X25519 算法，“靓号”分别在主密钥和子密钥上，目前 GnuPG 2.4 无法导入这类密钥，适用于 Sequoia 等支持 RFC 9580 的实现。

`--min-rarity` 让不匹配任何 pattern、但整个指纹足够规律的密钥也能命中，可以单独使用，也可以和 `-p` 同时使用。稀有度的单位是“固定 hex 位数”，即均匀随机的 40 位指纹达到同等规律程度的概率是 16 的负多少次方，例如 8 和匹配 8 位固定字符一样难。程序统计以下几种规律，并取其中最稀有的一项：

- 相邻位相等的个数（如 `AAAA`），服从 Binomial(39, 1/16)；
- 间隔一位相等的个数（如 `ABAB`），服从 Binomial(38, 1/16)；
- 任意两位相等的对数，即重合指数（index of coincidence），只用到少数几种字符时会很高，对应字符分布的 Rényi-2 熵低；
- 结尾按周期 p（1 到 8）连续重复的长度（如 `…AAAA`、`…739739739`），即末尾有多少位依次等于其前 p 位的字符，长度 ≥ t 的概率恰为 16^-t。前三项统计整个指纹，看不到只出现在结尾的周期结构。

每项的阈值都按精确尾概率换算。任一项达标即命中，所以实际命中概率不超过各项尾概率之和，进度条的预估也按这个和计算。阈值低于 8 时命中会比较频繁，而每次命中都要在 CPU 上构造并签名完整密钥。启用后 GPU 每次哈希多出约三百次整数运算（尾部周期项几乎总在最后一个字内结束），对 ed25519 这类单个 SHA-1 块的密钥影响最明显。

# 性能对比

| Repo | 计算方式 | 速度（hash/s） | 注释 |
| - | - | - | - |
| [RedL0tus/VanityGPG](https://github.com/RedL0tus/VanityGPG) | CPU | 165m | Xeon w5-2465X ×16 cores <br> Arch Linux |
| 这个项目 | CPU | 120m | Xeon w5-2465X ×16 cores <br> Arch Linux <br> CPU 也可以是 OpenCL 的计算设备，虽然性能损耗比较严重…… |
| [cuihaoleo/gpg-fingerprint-filter-gpu](https://github.com/cuihaoleo/gpg-fingerprint-filter-gpu) | GPU | 1b | A16 1/8 <br> Ubuntu 24.04 |
| 这个项目 | GPU | 1.5b | A16 1/8 <br> Ubuntu 24.04 |
| [TransparentLC/webgl-vanity-gpg](https://github.com/TransparentLC/webgl-vanity-gpg) | GPU | 2b | GTX 1070 <br> Windows 11 |
| 这个项目 | GPU | 3b | GTX 1070 <br> Windows 11 |
| [TransparentLC/webgl-vanity-gpg](https://github.com/TransparentLC/webgl-vanity-gpg) | GPU | 7b | RTX A5500 <br> Windows 11 |
| 这个项目 | GPU | 12b | RTX A5500 <br> Windows 11 |
| 这个项目 | GPU | 32b | RTX 4090 <br> Ubuntu 22.04 |
| 这个项目 | GPU | 240m | RTX 4090 <br> Ubuntu 22.04 rsa4096 |
| 这个项目 | GPU | 42b | RTX 5090 <br> Windows 11 |
| 这个项目 | GPU | 380m | Apple M1 Pro |
| 这个项目 | GPU | 1.6b | Apple M4 Pro |

除另有标注外，以上的速度均为生成 cv25519 类型的密钥的速度。
