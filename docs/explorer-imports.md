# `explorer.exe` import table — recon summary

Source: `objdump -p explorer.exe` on the extracted Windows 8.1 x64 binary.
Version: `6.3.9600.17415 (winblue_r4.141028-1500)`. Host DLLs checked: Windows 10 `10.0.19041.*`.

## Ordinal imports

| DLL | Ordinal imports | Count |
|---|---|---|
| SHELL32.dll | 137, 893, 132, 91, 254, 54, 61, 64, 896, 60, 2, 244, 711, 4, 731, 644, 753, 733, 21, 25, 17, 16, 19, 67, 892, 206, 201, 904, 188, 899, 68, 200, 245, 89, 723, 190, 155, 18, 85, 100, 905, 526, 23, 134, 22, 764, 727, 850, 95, 152, 840, 680, 165, 885, 787, 193, 88, 895, 74, 792, 790, 906, 181, 894, 162, 645 | 66 |
| SHLWAPI.dll | 548, 172, 193, 236, 278, 24, 225, 178, 484, 509, 635, 163, 571, 467, 433, 279, 413, 478, 204, 165, 197, 292, 479, 388, 164 | 25 |
| SHCORE.dll | 130, 145, 126, 162, 213, 120, 183, 200, 186, 187, 190, 191, 122, 123, 121, 170, 193, 143, 142, 141, 184 | 21 |
| UxTheme.dll | 122, 86, 106, 104, 121, 120, 118, 98 | 8 |
| dwmapi.dll | 138, 141, 113, 127, 114, 124, 140 | 7 |
| OLEAUT32.dll | 6, 2, 4, 277, 8, 150 | 6 |
| USER32.dll | 2005, 2530, 2522 | 3 |
| TWINAPI.dll / profapi.dll / dcomp.dll | 9 / 104 / 1017 | 3 |

Named imports also include `CoCreateInstance` from `api-ms-win-core-com-l1-1-1.dll`, plus many named exports from SHCORE, SHLWAPI, SHELL32, UxTheme, dwmapi, KERNEL32, USER32, GDI32, msvcrt and the `api-ms-win-*` API sets.

## Which are present on Windows 10

Every ordinal above is exported by the corresponding Windows 10 System32 DLL. Every ordinal above that belongs to one of the local 8.1 DLLs in this folder is also exported by that local 8.1 copy. `OLEAUT32.dll` is not in the local folder and must come from the OS. `TWINAPI.dll` does exist in Windows 10 System32.

Therefore none of these imports needs a custom stub for ordinal availability. The `.def` forwarders in this project cover a small, explicit set of **named** imports; ordinal IAT slots are only inspected/patched, never blanket-replaced.

## About dwmapi#1 and uxtheme#6

- `dwmapi.dll` reports `Ordinal Base 100`; ordinal 1 is invalid by construction. Its first real ordinal is 100.
- `uxtheme.dll` ordinal 6 exists in both the local 8.1 DLL and Windows 10's copy (ordinal 1 is a `SHUNIMPL.#440` forwarder).
- A scan of every local DLL's import table found no import of `dwmapi#1` or `uxtheme#6`.

Conclusion: the reported "ordinal not found" errors came from a replacement/stub module in the load chain, not from the ISO DLLs or the Windows 10 system DLLs. This is why `wrp81.dll` forwards by name and never shadows a full DLL.
