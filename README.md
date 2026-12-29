# SMB for OpenVMS VAX

> **Contains agentic created code. If this isn't for you, look elsewhere. Use at your own risk.**
>
> Most of this project was written by an AI coding agent (Claude Code) and has not been independently audited. It makes no promise
> that it is correct, secure or fit for any purpose. It has been tested on **OpenVMS VAX V7.3 with TCP/IP Services V5.1 only**,
> on an emulated VAX, and only against **Microsoft Windows (10.0.17763 and 10.0.26300)** and **Samba** as peers. Read [SECURITY.md](SECURITY.md) before exposing it to anyone.

SMB file sharing for OpenVMS VAX 7.3, in both directions, over the installed TCP/IP Services:

| Part | What it is |
|---|---|
| `smbd` | an SMB 2.0.2 **server**: Windows, macOS and other clients use VMS directories as shares |
| `SMBACP` + `SMBDRIVER` | an SMB **client file system**: a share on another server is mounted as a VMS disk (`SMAn:`) |
| `SMBCTL` | the DCL command that manages both |

It is developed and run on an emulated VAX (OpenVMS V7.3, DEC C V6.4). Treat it as experimental software: see [Limits](#limits).

## Provenance

| Source | What came from it |
|---|---|
| [davepl/pdpsrc](https://github.com/davepl/pdpsrc) `bsd/smbd` (2.11BSD) | the starting point of the server: SMB 2.0.2 in K&R C, NTLMv2/SPNEGO, signing, compounds, share enumeration. The wire and crypto code here started from it |
| MS-SMB2, MS-NLMP, MS-FSCC, MS-FSA | wire formats and behaviour |
| DECUS ACP examples and the OpenVMS I/O User's Reference | the ACP and driver interfaces |

**Licence.** This project's `LICENSE` is BSD 2-Clause. The davepl reference it started from
is to be licensed under 2BSD (2-clause BSD) by its author, who has agreed; that licence file is **pending** upstream.

## The port, in overview

The reference server is a Unix process-model program. The protocol logic carried over; the platform did not.

| Unix mechanism | On VMS |
|---|---|
| `fork` per connection | one `SMBD.EXE` per connection, started by the TCP/IP Services auxiliary server |
| `chroot`, `setuid` | share roots are directory specs with checked name mapping; the server acts as the mapped VMS user (`$PERSONA`) |
| POSIX file calls | RMS and block I/O; Files-11 attributes, dates and versions |
| `flock`, `fcntl` locks | RMS sharing and the distributed lock manager |
| `/etc` files, `/dev/urandom` | logical names, own account and share files, an entropy pool file |

The code is K&R-style C, because DEC C on VAX has no 64-bit integer, with Macro-32 where C cannot do the job. The portable
core also builds on a Unix host, where most tests run. The VAX build is MMS, generated from `vms.build.json`.

The client side has no Unix ancestor here. It is a pseudo-device driver and a user-mode C ACP with a small kernel-mode
shim, the shape of the VMS NFS client. The SMB2 client engine inside it does no I/O of its own and runs on `$QIO` and ASTs.

## `smbd`: the server

- **Protocol:** SMB 2.0.2; compound requests; credits; share enumeration (`srvsvc` over `IPC$`).
- **Logon:** NTLMv2 (SPNEGO or raw). Signing is negotiated, or required with `SMBD_SIGNING=required`.
- **Identity:** a user file maps each SMB account to a VMS user, whose own file protection then applies.
- **Files:** listing, wildcards, create, read, write, rename, delete, directories, file and volume information, free space.
- **VMS semantics:** `VAR`+CR record files are served as CR LF text, with the same size in every reply; other formats are
  byte-exact. New files are staged and published on close. Versions follow the create disposition.
- **Client accommodations:** the Apple (AAPL) extensions for macOS; mapping of dot names such as `.git` onto ODS-2.
- **Share modes** between all clients (`STATUS_SHARING_VIOLATION`), also keeping local programs from writing when a client
  denies writers.
- **Byte-range locks** through the lock manager, with RMS record locks for fixed-length files so local programs see them.
- **Extended attributes:** `smbd` serves and accepts one EA, `DEC-ODS-1`. It has two sections: the ODS-1 section, the form
  used on ODS-1 systems, and an appended ODS-2 section (`ODS2`) for what ODS-1 cannot express, such as the exact record
  format and attributes, organisation, bucket and VFC sizes, owner and version limit. The EA is not stored as such: it is
  built from the Files-11 file header on each query, and setting it writes the header (the owner is not changed). Other
  EAs are refused, or dropped with `/EA=IGNORE`.

Install with the PCSI kit (`kit/SMB_INSTALL.TXT`). The administrator's manual is `docs/smbd.md`.

## `SMBACP`: the client file system

A mounted share is an ordinary disk to DCL, RMS, `DIRECTORY`, `COPY` and the editors.

- **Protocol:** SMB 2.0.2, 2.1, 3.0 and 3.0.2; asynchronous requests, compounds, read-ahead, idle probes.
- **Files:** read and in-place write of binary files; text files presented as `VAR`+CR records; append, create, delete,
  rename, directories to 8 levels.
- **Shared update:** a file opened for record-locking update is closed to writers on other systems and to programs on the
  server (per file; record locks work among the processes of the system that has it). Needs a server that enforces share modes.
- **Mounts:** one `SMAn:` unit per mount, private to the job by default or `/SYSTEM`; logical name `SMB$host-share`;
  removed with the ordinary `DISMOUNT`.

The kit installs it and starts it at every boot (`tools/SMBC_STARTUP.COM`). The design is in `docs/smb-acp.md`.

## `SMBCTL`: the command

```text
$ SMBCTL ADD SHARE DATA DUA0:[DATA] /WRITE /COMMENT="Project data"
$ SMBCTL ADD USER ALICE /VMS_USER=ALICE          ! asks for the password
$ SMBCTL SHOW USER /FULL

$ SMBCTL MOUNT \\server\share alice               ! asks for the password
$ SMBCTL SHOW MOUNTS
$ SMBCTL SHOW SHARES \\server alice
$ DIRECTORY SMB$SERVER-SHARE:[000000]
```

| Area | Commands |
|---|---|
| Server shares and users | `ADD`, `SET`, `SHOW`, `REMOVE` for `SHARE` and `USER`; `SHOW SERVER` |
| Client | `MOUNT`, `SHOW MOUNTS`, `SHOW STATUS`, `SHOW SHARES`, `SHOW CLIENT`, `SET CLIENT ID` |
| Help | `HELP SMBCTL`, or `HELP` at the `SMBCTL>` prompt |

It is a DCL verb (`SMBCTL.CLD`), added to the system command table by the install procedures. Write a share as
`\\server\share`, or quote it (`"//server/share"`): DCL reads an unquoted slash as a qualifier. Passwords are never stored;
the account file holds NT hashes.

## SMB versions

| Dialect | `smbd` (server) | `SMBACP` (client) | Signing |
|---|---|---|---|
| SMB 1 (CIFS) | negotiate upgrade only | no | |
| SMB 2.0.2 | **yes** | **yes** | HMAC-SHA256 |
| SMB 2.1 | no | **yes** | HMAC-SHA256 |
| SMB 3.0 | no | **yes** | AES-128-CMAC |
| SMB 3.0.2 | no | **yes** | AES-128-CMAC |
| SMB 3.1.1 | no | no | |

**Server.** `smbd` always selects 2.0.2. A newer client connects as long as its offer includes 2.0.2; an offer without it
is refused (`STATUS_NOT_SUPPORTED`). A client that opens with an SMB 1 negotiate listing `SMB 2.002` or `SMB 2.???` is moved
to SMB 2. There is no SMB 1 file service. A client set to require SMB 2.1 or later cannot connect.

**Client.** A mount offers 2.0.2, 2.1, 3.0 and 3.0.2 and the server picks, so a server that allows only 3.1.1 cannot be
mounted. Neither can a server or share that requires encryption. There is no command to restrict the offer. From 2.1 on the
client sets a credit charge of one per request, which limits a request to 64 KB. `SHOW MOUNTS` reports the dialect and the
signing in use (`security=sign-cmac` or `sign-hmac`).

## Crypto and interoperability

The algorithms are the project's own small C files in `src/crypto/`. No external crypto library is used.

| Use | Algorithm | Server | Client |
|---|---|---|---|
| Logon | NTLMv2: MD4, HMAC-MD5; MIC and key exchange (RC4) | yes | yes |
| Signing, SMB 2.0.2 and 2.1 | HMAC-SHA256 | 2.0.2 | yes |
| Signing, SMB 3.0 and 3.0.2 | AES-128-CMAC, SP 800-108 key derivation | no | yes |
| SMB 3 encryption | | no | no: a server that requires it is refused |
| SMB 3.1.1, Kerberos | | no | no |

The client follows the November 2026 Windows NTLM hardening. Signing in software is slow on this CPU
(HMAC-SHA256 about 290 KB/s).

| Pairing | Seen working |
|---|---|
| `smbprotocol`, Impacket → `smbd` | the server test suites |
| Windows → `smbd` | logon, `net view`, `net use`, `dir`; Explorer (10.0.26300) works against the shares |
| macOS → `smbd` | share mounted and used to transfer this project's sources |
| `SMBACP` → Windows | SMB 3.0.2, signed with AES-CMAC |
| `SMBACP` → Samba server | mounted and used |
| `SMBACP` → `smbd` | SMB 2.0.2, signed or unsigned |

Not yet verified: a Samba client against `smbd`, and EA behaviour with real Windows copy
tools.

## Limits

- **Server:** SMB 2.0.2 only; at most eight shares; no oplocks, leases, change notification, security descriptors or
  alternate data streams; a file can be truncated to zero but not shrunk otherwise.
- **Locks:** byte-range locks apply between SMB clients, and for sequential files with fixed-length records (the default
  for new binary files) `smbd` also takes RMS record locks, so a local program that locks records and an SMB client that
  locks ranges exclude each other, and an SMB write over a record a program holds is refused. SMB reads are not checked
  against record locks, and other file formats are not covered. The number of records one connection can lock is set by
  the lock quota of the service account. An open file is subject to RMS file sharing: a local open that refuses to share fails
  (`RMS-E-FLK`) while an SMB client has the file open. Details: `docs/smbd.md` 6a.8.
- **Client:** it sends no byte-range locks and requests no oplocks or leases. It denies other clients nothing but writing,
  and only while a file is open for shared (record-locking) update. There is no reconnect. A change made by another client is seen at the next lookup of the file; a file
  that is already open may not show it. One version per file. Files whose names have characters outside letters, digits,
  `$ _ - .` (a space, for instance) are not listed. `/GROUP` mounts are not implemented.
- **Stability:** three stalls of the VAX seen during client write testing have not been explained.

## Reporting a problem with `smbd`

1. In `SYS$SYSDEVICE:[TCPIP$SMB]SMBD_AUX_RUN.COM` remove the `!` from `DEFINE/PROCESS SMBD_VERBOSE 1`. New connections then log one line
   per request (command, status, counts) to `SMBD.LOG`. Put the `!` back afterwards: the logs grow fast.
2. Repeat only the failing action, from one client. Note the time, the command and the exact error text.
3. Copy the logs of that connection from `SYS$SYSDEVICE:[TCPIP$SMB.LOG]`: `SMBD.LOG` and `SMBD.ERR` (`DIRECTORY/DATE` shows which version).
   Each connection makes its own versions and only the last 10 are kept, so copy them before you repeat the test. They can be read while
   the connection is open.
4. Attach the output of `PRODUCT SHOW PRODUCT SMB`, `TCPIP SHOW SERVICE SMBD /FULL`, `SHOW LOGICAL SMBD_*` and `SMBCTL SHOW SHARE`, and
   what the client is (system, version, the command or program).
5. Never attach `USERS.DAT`, `SHARES.DAT` or `SEED.HEX`: the user file holds password hashes. The logs can hold user and file names, so read
   them before you send them.

## Reporting a problem with `SMBACP`

A report that comes with a trace can be diagnosed; one without usually cannot. To make one:

1. Dismount the unit if it is mounted, then mount again **with the trace on**:
   `$ SMBCTL MOUNT/TRACE "//server/share" user` (it asks for the password).
2. Repeat the problem, and nothing else, so the trace is short: the command or program that fails, and its error message.
3. `DISMOUNT SMAn:` (the unit named by `SMBCTL SHOW MOUNTS`). The ACP writes one line per request to `SYS$MANAGER:SMBnACP.LOG`, where `n` is the unit
   number, and the log is complete and readable once the unit is dismounted; while it is mounted RMS may refuse to read it (`RMS-F-RER`, `RMS-E-FLK`).
4. Attach that log to the report, with the output of `PRODUCT SHOW PRODUCT SMB`, `SMBCTL SHOW MOUNTS` taken before the dismount (it gives the SMB dialect, the
   signing and the server's capabilities), and what the server is (Windows, Samba, this project's `smbd`).

The trace holds file names and the raw requests RMS sent, but not passwords. Read it before you send it if the names matter. The trace costs time and disk
(a busy mount writes hundreds of blocks), so mount without `/TRACE` for ordinary use, and `PURGE` or delete old `SMB*ACP.LOG` files.

## Building

`vms.build.json` lists the targets, their sources and their link options. `tools/mmsgen.py` turns it into an MMS description
file:

```text
python3 tools/mmsgen.py --model vms.build.json --target all      # writes all.mms
```

`docs/BUILDING.md` has the model, the layout on the VAX and the kit.

## Repository

| Path | Contents |
|---|---|
| `src/smbd/`, `src/ctl/`, `src/acp/` | the server, `SMBCTL`, the client file system |
| `src/lib/`, `src/crypto/` | shared code, the client engine (`lib/client/`), crypto |
| `tools/` | install and startup procedures, `mmsgen.py` (the MMS generator) |
| `kit/` | the PCSI kit: product description, installer and remover, release notes |

| Document | Subject |
|---|---|
| `docs/smbd.md` | the server: installation and administration, then as built: architecture, files, text policy, versions, times, identity, signing |
| `docs/smb-acp.md` | the client: driver, ACP, SMB2 engine, TCP/IP I/O, private mounts |
| `docs/BUILDING.md` | building |
