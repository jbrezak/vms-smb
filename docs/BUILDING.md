# Building on OpenVMS VAX

The product is built on the VAX itself with DEC C V6.4, MACRO-32 and MMS. The build is described by one file,
`vms.build.json`; `tools/mmsgen.py` turns it into an MMS description file.

## The model

`vms.build.json` has a list of `targets`. A target has a `type`: `executable`, `olb` (object library) or `mlb` (macro
library, one `.mar` source). Its other keys:

| Key | Meaning |
|---|---|
| `remoteRoot` | the directory on the VAX, relative to the build root: `[.SRC]`, `[.PROBE]`, `[.KIT]` |
| `sources` | the `.c` and `.mar` files |
| `includeFiles` | every header the sources include, transitively |
| `cc`, `macro`, `link` | qualifiers for the compiler, the assembler and the linker; `link.libraries` are option-file lines (`SYS$SYSTEM:SYS.STB/SELECTIVE`, `SYS$SHARE:UCX$IPC_SHR/SHARE`, `BASE=0`); `link.ignoreWarnings` lets a link finish with a warning such as `%LINK-W-USRTFR` |
| `macro.libraries` | macro libraries added to each `.mar` compile: `SYS$LIBRARY:LIB.MLB` or a built `mlb` target |
| `dependsOn` | other `olb` or `mlb` targets that this one needs built first |

`tools/mmsgen.py` enforces what DCL and ODS-2 need: file names with exactly one dot and at most 39 characters of
`A-Z a-z 0-9 $ _ -`, qualifier values that are simple tokens or a relative directory such as `/INCLUDE_DIRECTORY=[-.SRC]`,
and MMS lines of at most 251 characters. The `release` section of the model describes the kit and is ignored by the generator.

## Layout on the VAX

The repository has `src/` split into subdirectories; the build tree on the VAX is flat:

| Repository | VAX |
|---|---|
| `src/**` (except `src/acp/`) | `[.SRC]` |
| `src/acp/*` (`smacp.h` goes to `[.SRC]`) | `[.PROBE]` |
| `tools/*` | `[.TOOLS]` |
| `kit/*` | `[.KIT]` |

Copy the files to the VAX in that layout (FTP in ASCII mode keeps the text files as RMS records), then generate the description
file, copy it next to the sources and build:

```text
python3 tools/mmsgen.py --model vms.build.json --target all      # writes all.mms
$ MMS/DESCRIPTION=ALL.MMS SMBD.EXE                                ! or SMBCTL.EXE, SMBACP.EXE, SMBDRIVER.EXE
```

The targets are `smbcore` (the server's object library), `smbc` (the client engine), `smbmac` (the macro library of the
client file system), `smbd`, `smbctl`, `smbacp` and `smbdriver`. TCP/IP Services V5.1 supplies the socket library.

## The PCSI kit

The kit is `PRODUCT PACKAGE` of the built images and the procedures listed in `release.bundles`:

```text
$ PRODUCT PACKAGE SMB /SOURCE=SMB_PDF.TXT /DESTINATION=[] /MATERIAL=[.MAT] /FORMAT=SEQUENTIAL
```

`[.MAT]` holds `SMBD.EXE`, `SMBCTL.EXE`, `SMBACP.EXE` and `SMBDRIVER.EXE` and the command procedures and help files that the
product description (`kit/SMB_PDF.TXT`) names. `kit/SMB_INSTALL.TXT` describes the installation.
