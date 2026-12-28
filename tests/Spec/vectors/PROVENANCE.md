# Ascon test vector and reference provenance

All vectors and the Python reference implementation match **NIST SP 800-232**
(*Ascon-Based Lightweight Cryptography Standards for Constrained Devices*, final,
August 2025, doi:10.6028/NIST.SP.800-232).

## Official KAT files (`ascon/ascon-c`)

- Repository: `https://github.com/ascon/ascon-c`
- Commit: `446347f21b209f3921c65ece70027c366cbe1693` (`update references to NIST SP 800-232 to final version`)

| Algorithm | Source URL | Upstream cases | Committed subset (`ascon.luau`) | Upstream SHA-256 |
| --- | --- | ---: | ---: | --- |
| Ascon-AEAD128 | `https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt` | 1089 | 256 | `bbbc34692fe05e5fda0a3b025585622ab3e3747495e5e3655b29aae8c2a4bd33` |
| Ascon-Hash256 | `https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_hash/asconhash256/LWC_HASH_KAT_128_256.txt` | 1025 | 195 | `b7d6fbc51362f0d62bc7e57b21f3e83242983434a7c92320a4956d915749df17` |
| Ascon-XOF128 | `https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_hash/asconxof128/LWC_XOF_KAT_128_512.txt` | 1025 | 195 | `d7f5a23f37fc969896e48246700bc859fa324f2d309164043361376068e30852` |
| Ascon-CXOF128 | `https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_cxof/asconcxof128/LWC_CXOF_KAT_128_512.txt` | 1089 | 256 | `abcbb0cc851a7f9cfc5ea2bcaf3eba5b2056e37fcb8ce541ceda1d1b960fc9dc` |

The committed subset in [ascon.luau](ascon.luau) preserves exact expected hex outputs
from the upstream files without modification:

- `aead128`: all 16×16 pairs of PT and AD lengths in `{0, 1, 2, 3, 7, 8, 9, 14, 15, 16, 17, 23, 24, 25, 31, 32}`.
- `hash256` and `xof128`: all message lengths `0..128`, every multiple of 16 from `144..1024`, plus boundary lengths `135, 136, 137, 255, 256, 257, 511, 512, 513, 767, 768, 769, 1023, 1024` (195 cases each).
- `cxof128`: all 16×16 pairs of message and customization lengths in `{0, 1, 2, 3, 7, 8, 9, 14, 15, 16, 17, 23, 24, 25, 31, 32}`.

## Vendored Python reference (`meichlseder/pyascon`)

- Repository: `https://github.com/meichlseder/pyascon`
- Commit: `ed24e54abf9507d26fa49b46a56091570c7e743e`
- License: CC0 1.0 Universal (`tests/Interop/pyascon_LICENSE`, SHA-256 `a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499`)
- File: `tests/Interop/ascon.py` (unmodified)
- Source URL: `https://raw.githubusercontent.com/meichlseder/pyascon/ed24e54abf9507d26fa49b46a56091570c7e743e/ascon.py`
- SHA-256: `b799653fc09e56fc4eb72c90b3574b967b3ead4c337b2402123148d5b1873eda`

`tests/Interop/ascon.py` was verified to match all 4,228 upstream KAT entries across
all four algorithms before being used as the differential oracle. Note that `pyascon`'s
upstream README still mentions the SP 800-232 initial public draft; the algorithm math
matches the final August 2025 standard and all final `ascon-c` KAT files.
