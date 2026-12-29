# SMB2 client file system for OpenVMS VAX 7.3: driver and ACP

A share on another SMB server is mounted as a native VMS disk, `SMAn:`, so that `DIRECTORY`, `TYPE`, `COPY`, `EDIT` and RMS programs work on it
unchanged. The shape is the one DEC's TCP/IP Services NFS client uses: a pseudo-device driver, a user-mode ACP and a privileged mount image.
The SMB2 client engine inside the ACP, its I/O layer and the mount scope and privileges are in sections 7 to 9; how the server presents text files
and versions is in `docs/smbd.md` (sections 9.2 to 9.4).

## 1. Components

```text
 DCL / RMS / applications                         SMBCTL (user mode: mount, dismount, status)
        |  $QIO ACP-QIO + virtual I/O                 |
        v                                             v
 +----------------------------------------------------------------------+
 | SMBDRIVER.EXE   Macro32 pseudo-device driver, template SMA0:         |   kernel
 |   DPT/DDT/FDT; ACP FDT routines -> EXE$QIOACPPKT                    |
 +----------------------------------------------------------------------+
        |  AQB queue (REMQHI / SCH$WAKE)                  ^ completion (COM$POST)
        v                                                 |
 +----------------------------------------------------------------------+
 | SMBACP kernel shim (smbacp.mar, four $CMKRNL entries)                |   kernel (process context)
 +----------------------------------------------------------------------+
        |  request record (src/acp/smacp.h)
        v
 +----------------------------------------------------------------------+
 | SMBACP.EXE  C: request dispatch, node and FID tables, name and       |   user mode
 |   attribute mapping, DEC-ODS-1 EA, SMB2 client engine, NTLMv2,       |
 |   TCP through TCP/IP Services ($QIO with ASTs)                       |
 +----------------------------------------------------------------------+
        |  TCP 445
        v
 SMB server (Windows, Samba, this repository's smbd)
```

| Part | Source | Role |
|---|---|---|
| `SMBDRIVER.EXE` | `src/acp/smbdriver.mar` | the pseudo-device driver; `SMA0:` is a **template unit**; every mount is a clone `SMAn:`; loaded with `SYSGEN CONNECT` |
| `SMBACP.EXE` | `src/acp/smbacpc.c`, `smbfs.c`, `smbacp.mar`, `smbprocs.mar`, `klogk.mar` | the file system process, one per mount (`SMAnACP`) |
| `SMBMOUNT` | `src/ctl/smbmount.mar` | the mount entry, `SMB_MOUNT`, linked into `SMBCTL` and run through `$CMKRNL` |
| `SMBCTL.EXE` | `src/ctl/smbctl.c`, `smbctl_acp.c` | the control program and DCL verb (`SMBCTL.CLD`) |
| the engine | `src/lib/client/smbc*.c`, `smbconn.c` | SMB2 client: no I/O of its own, matched by MessageId; see section 7 |

**Design rules.** The kernel side only moves IRPs and completion status; no protocol or file logic runs in kernel mode. The engine is
separate from the VMS glue. The kernel never waits for the network: the ACP completes
each IRP when the answer arrives, and several requests can be outstanding. The data path is byte-exact: RMS record semantics come from RMS
itself, and the ACP serves bytes. Nothing requires ODS-2 structures: FIDs and attributes are synthesised.

## 2. The kernel shim

`SMBACP.EXE` never touches a kernel structure. Four `$CMKRNL` entries in `smbacp.mar` do the privileged work:

| Entry | Does |
|---|---|
| `ACP_ATTACH_K` | finds the ACP's AQB by its PID, clears `AQB$V_CREATING` (tells the mount tool it runs), locks the code that runs at raised IPL |
| `ACP_FETCH_K` | `REMQHI` the next IRP from `AQB$L_ACPQFL`; `IO$_MOUNT` and `IO$_ACPCONTROL` (dismount) are answered here; any other request is copied out (function, status bits, pid, unit, up to 16 AIB descriptors with their texts) and the call returns 1; 0 = queue empty |
| `ACP_COMPLETE_K` | copies the answer into the caller's buffer, completes the IRP (`COM$POST`) and, when asked, gives back the requester's open file count |
| `ACP_DONE_K` | reports that the last volume is gone, so the ACP can remove its logical name and end |

**Virtual block I/O reaches the ACP by the window-turn route**, as DEC's NFS client does: the driver's FDT uses the stock
`ACP$ACCESS/DEACCESS/MODIFY/MOUNT/READBLK/WRITEBLK` routines (so `EXE$QIO` does the buffer locking and IRP set-up), an open file gets a window that
maps no extent, and the failed mapping queues the IRP to the ACP (`EXE$QIOACPPKT`). The ACP does the transfer over the network and completes the
IRP after copying with `IOC$MOVTOUSER`/`IOC$MOVFRUSER`. There are no fake LBNs and no custom virtual-I/O FDT routine.

## 3. Mounting and dismounting

`SMBCTL MOUNT //server/share [user [password]]` (section 9 for `/SYSTEM`) assigns the template, which makes a clone: `EXE$ASSIGN` copies the UCB
and ORB, numbers the unit, sets `UCB$V_DELETEUCB` and `UCB$V_ONLINE` and calls the driver's cloned-UCB routine. `SMB_MOUNT` then builds, in kernel
mode, the VCB and AQB, the mount list entry (MTL, so the stock `DISMOUNT` finds it), the process `SMAnACP` and the volume lock name `SMAn`. The
**volume label** is the first 12 characters of the share name, upper case. The mount connects, negotiates, logs on and tree-connects; only then does
it publish the unit and define the logical name.

- **Dismount** is the stock `DISMOUNT SMAn:`. The ACP releases the volume and drops its reference; the dismounting process's own channel is deassigned
  last, the count reaches zero and `IOC$DELETE_UCB` removes the unit; the ACP process ends. A mount whose connection was lost is dismounted the same way.
- **Several mounts** at once each have their own `SMAnACP`, SMB connection and idle probe.
- **A mount that cannot connect is not left behind.** `SMBCTL` dismounts it and says why, with an NT status it explains: name does not resolve
  `C00000BE` (hint: `.local` is mDNS, which the VAX does not resolve), connection refused `C0000236`, host unreachable `C000023D`, timed out
  `C00000B5`, logon failure `C000006D`, no such share `C00000CC`, otherwise `C000020C`.
- **Completion order:** `POST_COMMON` decrements `VCB$W_TRANS` **before** `COM$POST`, because the post completes the user's I/O at once and a higher
  priority user process may run its `DISMOUNT` before the ACP gets the CPU back (`%DISM-W-USERFILES`).
- **Logical name.** For a mount, `SMBCTL` defines `SMB$<host>-<share>` = `SMAn:`: the host is the first label of a DNS name (`vax.example` -> `VAX`) or the
  whole IPv4 address with its dots made underscores (`192.0.2.99` -> `192_0_2_99`); a `:port` is dropped; characters other than letters, digits,
  `$` and `_` become `_`, so the one hyphen is always the separator (`smctl_logical_name`, `src/lib/smctl.c`). `MOUNT` prints
  `SMBCTL-I-LOGICAL, SMB$VAX-DATA = SMA140: (job table)` and sets the DCL symbols `SMBCTL_DEVICE` and `SMBCTL_LOGICAL`. A private mount's name is in the job table;
  a `/SYSTEM` mount's name is in `LNM$SYSTEM_TABLE`, executive mode (made by `lnm_exec` through `$CMEXEC`), is redefined if stale and removed when the last
  volume goes.
- **`SHOW SHARES`** is not the ACP's business: `SMBCTL SHOW SHARES //server user` makes its own connection in user mode with the BSD-socket variant of
  `smbconn.c` (an ordinary user may run it), tree-connects `IPC$` and runs `srvsvc` (`smbc_srvsvc.c`). It needs no mount, driver or ACP.
- **`SMBCTL` is a DCL verb** (`src/ctl/SMBCTL.CLD`, flat: a nested `KEYWORD SYNTAX=` does not work on V7.3). DCL parses the line and `cli_fill` reads the parameters
  and qualifiers into the words the foreign-command and prompt paths use, so there is one executor. Unquoted text is upper-cased (names compare
  case-blind); `//server/share` needs quotes (an unquoted slash is a qualifier) or the `\\server\share` form. `HELP` at the `SMBCTL>` prompt reads
  `SYS$HELP:SMBHELP.HLB` (`SMBCTL.HLP`).
- **Start at boot:** the kit's `SMBC_STARTUP.COM` installs the images and starts the client at every boot.

## 4. The network side

**Sockets are `$QIO` with ASTs; nothing polls.** `src/lib/client/smbconn.c` uses TCP/IP Services `$QIO` (`smbconn.h` is its interface). The socket is `$ASSIGN TCPIP$DEVICE:`, `IO$_SETMODE` with the socket
characteristics, then the connect is `IO$_ACCESS` with an AST (item `TCPIP$C_SOCK_NAME`). The ACP is privileged (`[1,1]`), so no `decc$get_sdc` is needed.

- One read (8 KB buffer) and one write outstanding. A read completion hands what arrived to `smbc_input` (several frames per read are normal) and re-posts it; failure,
  `SS$_LINKDISCON` (0x20EC) or a zero count is end of stream: `smbc_closed()` completes every request with `SMBC_ST_CLOSED`, the state becomes FAILED and no read is re-posted.
  The write copies the engine's output into a private 8 KB buffer, because the engine compacts its own buffer.
- ASTs only record and wake: they set a `volatile` done flag and `$WAKE` the process; the IOSBs are the truth. The mainline (`sconn_service`) is the only code that runs
  the engine, so there is no AST-versus-engine race, and a wake that arrives before `$HIBER` is latched (`PCB$V_WAKEPEN`).
- Deadlines: one `$SETIMR` (1 s, re-armed from the mainline) drives `smbc_tick`. The whole mount sequence has a 60 s limit (the system's TCP connect timeout is 75 s). The
  engine's request clock starts when the connect completes.
- A host name is resolved with `gethostbyname` (blocking); a dotted address needs no lookup.

**Health.** The idle probe is a safety net, not a heartbeat: after 60 s without a message in either direction (`SC_ECHO_MS`) the ACP sends an ECHO through the
engine's ordinary request path (30 s request deadline, so a silent server is declared dead after about 90 s). An answer clears the health flag; anything else
sets it, and the mainline does `smbc_closed()` so no IRP is left hanging and tears the connection down. There is **no reconnect**. TCP keepalive is on.
`SHOW MOUNTS` prints `healthy`, `disconnected` or `not connected`, the dialect and signing (`security=sign-cmac` or `sign-hmac`), the probe counts and
the seconds since the last message. `SHOW MOUNTS` and `SHOW STATUS` read only the ACP's own state and send nothing, so they do not mask an idle connection.

**Dialects and signing** (README, "SMB versions"): the engine offers 2.0.2, 2.1, 3.0 and 3.0.2, signs 2.x with HMAC-SHA256 and 3.x with AES-128-CMAC under a key derived
from the session key (SP 800-108 counter mode, `smb3key.c`), keeps the session key and the signing key apart, and **refuses encryption** and a server that
offers only 3.1.1. A dialect that was not offered is refused with `STATUS_NOT_SUPPORTED`. From 2.1 on a request carries a credit charge of one, which limits a request
to 64 KB. Compound (related) requests go out as one frame (`smbc_compound_begin/end/abort`). Logon follows the Windows NTLM hardening.

## 5. Files

### 5.1 Names, nodes and listings

- The FID that RMS holds is a **node** number. The node table has **256 nodes**; `node_victim` recycles the oldest FID of a file nobody has open, a directory only when no
  file can go, and never a node with a window, a write, a transfer, a listing or a request in flight.
- A listing grows by doubling (first 64 entries) and is limited by memory only; when memory runs out the request fails with `SS$_INSFMEM`, because a part of a directory
  would be a wrong answer.
- Path buffers are `SMBPATH` = 320 bytes; an overflow is `SS$_BADFILENAME`, never a truncation (a cut name could address another file). A VMS file specification is limited to 255
  characters. **Directories go eight levels deep**: the ninth is refused by RMS itself (`%RMS-F-DIR`). Against a VMS-hosted `smbd` the server's own depth counts: a share root
  three directories deep leaves five.
- RMS stops a `$SEARCH` after the match and never ends it (`DUMP`, `COPY`, `OPEN`), so the oldest idle search is recycled when the search table is full.
- Names with characters outside letters, digits and `$ _ - .` (a space, for instance) are not listed. One version per file.

**Attribute read by FID.** An `IO$_ACCESS` without `IO$M_ACCESS` whose FIB is only `FIB$L_ACCTL` and `FIB$W_FID` (10 bytes, as GNU Emacs sends it through the
C run-time library; RMS sends 32 or 96) reads the file's attributes by FID like any other. The FIB is used from a zero-padded copy (`fib_padded`, `smbfs.c`). A short FIB
**with** `IO$M_ACCESS` (RMS sends a 12-byte one for the second open of `APPEND`) is not ours and is answered "no such file" as before, which RMS takes as the cue to open by name.

### 5.2 Format, attributes and the EA

**The byte stream follows the Files-11 format in both directions; the EA only describes the file.** The open of a file is one compound, CREATE plus QUERY_INFO of the
`DEC-ODS-1` extended attribute (the form used on ODS-1 systems). A valid EA decides the format and **the data are not read at all**; only without an EA are the first
4096 bytes read on the handle just opened and given to the shared classifier (`src/lib/txtrec.c`, also used by `smbd`).
Nothing after that first sample changes the classification.

The EA supplies the format, record attributes, maximum record size, protection, allocation (`ALQ`; a raw file's allocation is at least the EA's), default extension
(`DEQ` -> `FAT$W_DEFEXT`), the contiguous option, the revision count and the dates. **The ODS-2 extension** (`src/lib/odsea.h`) is appended to the value of the same EA at
byte 96, after the 82-byte ODS-1 form that ODS-1 readers stop at: `"ODS2"`, a version byte, a reserved byte, a length, then the attributes ODS-1 cannot express.

### 5.3 Reading

- **Raw files** (`FIX/512` and the like) are served byte-exact. The EA's format wins.
- **Text files** (`VAR`+CR) are presented as records: the first open scans the file once (one compound CREATE + READ(64 KB), then READs and a CLOSE) through the shared line
  splitter (CR LF, CR, LF CR and LF end a line, terminators are never stored, a line over `TXT_MAXREC` is an error and is never cut), counts the packed size (`2 + len + (len odd)` per
  record), the longest line and the lines, and leaves a **checkpoint** at every chunk start at least 32 KB after the last. A `READVBLK` of packed offsets starts at the nearest checkpoint
  at or before the first wanted byte and feeds the splitter. A request past the packed size gets `SS$_ENDOFFILE`; the tail of the last block is zero.
- **Fallbacks:** an over-long line, or a text file over 4 MB (`TEXT_MAX`), is presented raw as a **stream** (`STM` if the sample has CR LF, else `STMLF`, RAT CR): RMS reads it
  natively and nothing is cut. A NUL after the sample makes the file raw `FIX/512`.
- **Handle adoption:** the CREATE of the classifier compound is kept as the open file's SMB handle (windows are counted), a text scan borrows it, and the last `IO$_DEACCESS` closes it. A
  request that only reads attributes closes it at once. There is no CREATE or CLOSE per read.
- **One read-ahead cache per open file** (all windows of the file share it): raw bytes for a raw file, packed records for a text file. A `READVBLK` inside the span is answered from memory; a
  miss fills it (raw: 64 KB reads aligned to the block; text: from the nearest checkpoint, or continuing the splitter where the last fill stopped). The read-ahead starts at 4 KB and doubles
  while the reader is sequential, to 64 KB raw and 32 KB of packed records.

### 5.4 Writing

The model is (create, enter, write, close; the EA only for raw formats; `VAR`+CR parsed across write boundaries and sent as payload plus CR LF with no EA; the end of file taken from
the attributes at the close; rename through `SET_INFO` / `FileRenameInformation`; delete as `FILE_DELETE_ON_CLOSE`), with VMS semantics where they differ: one `IO$_CREATE` creates and accesses.
What RMS sends for a `COPY` into the share is `IO$_CREATE|IO$M_CREATE|IO$M_ACCESS` (`ACCTL` write, `EXSZ` the source size as the preallocation, the attributes in the FAT), then `IO$_WRITEVBLK` window
turns, `IO$_MODIFY` with `FIB$M_EXTEND` when RMS runs out of allocation, and `IO$_DEACCESS`.

- A create that collides with a non-explicit version creates `smb$xxxxxxxx.tmp` instead (a name every server takes) and remembers the real name. A directory is created at once.
- **`APPEND` to a text file of more than one block:** RMS reads the buffer that holds the old end and writes the whole buffer back (up to 127 blocks), so the ACP keeps what is read of the last
  128 blocks before the old end (`txtrec.c`, `txt_old_*`, at most 64 KB per text file open for write). A write over old bytes must repeat them exactly; they are not sent again. A changed
  byte, or bytes that were never read, are refused.

### 5.5 Record locks and shared update

A record lock issues no I/O request to the ACP: RMS record locks are lock manager locks among the processes of the one system. **Shared update excludes writers on other systems:** on
`IO$_ACCESS` or `IO$_CREATE` with `FIB$M_WRITE` and `FIB$M_RMSLOCK` the ACP sends `ShareAccess` = read + delete (`smbfs.c`, `want_deny`); every other open keeps read + write + delete. A server
that enforces share modes (this repository's `smbd`) then refuses other writers with `STATUS_SHARING_VIOLATION`, which the ACP returns as `SS$_ACCONFLICT` ("file currently locked by another user"),
and keeps its own host's programs from writing (`docs/smbd.md` section 6b). A server that does not enforce share modes gives no exclusion. The client sends no byte-range locks and requests no oplocks or leases.

### 5.6 The open file quota

The FDT of an `IO$_ACCESS` with `IO$M_ACCESS` (and of `IO$_CREATE`) takes one count of the requester's `JIB$W_FILCNT`; giving it back is the ACP's job, as `F11BXQP` does it. `acp_credit` sets
`SA_F_CREDIT` in the request for an open or create that failed or gave no window and for a successful `DEACCESS` of a window; `ACP_COMPLETE_K` then finds the requester's PCB (`IRP$L_PID`, checked
against `PCB$L_PID`) at `IPL$_IOLOCK8` and does `ADAWI #1, JIB$W_FILCNT`. A plain `IO$_ACCESS` without the modifier (the directory lookups of RMS) takes nothing, so it is not credited.

## 6. Limits

- No reconnect: a lost connection fails every outstanding request and the mount is `disconnected`; dismount it and mount again.
- No oplocks, leases or change notification; a change made by another client is seen at the next lookup of the file, and a file already open may not show it.
- No SMB 3.1.1, no encryption, no Kerberos.
- A credit charge of one, so 64 KB per request from SMB 2.1 on.
- `/GROUP` mounts are not implemented.
- Three stalls of the VAX during client write testing have not been explained.
- Host name resolution is blocking.

## 7. The client engine (`src/lib/client/smbc.c`, `smbc_auth.c`)

The SMB2 client runs in the user-mode ACP. It is **asynchronous**; the encoders and decoders are C code in the ACP and the kernel part stays a
small Macro-32 shim.

### 7.1 Rules

1. **Every operation is a chain of links.** An operation builds a request, records it in the request table under its MessageId **before it is
   sent**, sends, and returns. A receiver matches each answer by MessageId and runs that request's completion function, which may send the next link
   or finish.
2. **No blocking anywhere** except what the caller chooses; mount-time work is driven to completion by the caller through the same engine.
3. **The engine does no I/O and keeps no OS state ("sans-I/O").** The caller feeds it bytes read from the stream (`smbc_input`, any chunking: split
   or coalesced frames), takes bytes to write (`smbc_out_pending` / `smbc_out_consumed`) and supplies the clock (`smbc_tick`). The same engine
   runs under `select()` on the host and under `$QIO` ASTs in the ACP.
4. **No malloc**: fixed tables and caller-supplied buffers.
5. **The slot is released before the completion function runs**, so the function can issue the next request at once; it gets a private copy of the
   request record, and pointers into the received frame are valid only during the call.
6. **Credits and MessageIds** are the engine's job.
7. **Deadlines per request:** a request not answered completes with `SMBC_ST_TIMEOUT`; a late answer finds no MessageId and is dropped. Interim
   `STATUS_PENDING` answers do not complete a request.
8. The ACP dequeues nothing else while a chain is outstanding ("serial wait"); the engine itself allows many requests in flight.

### 7.2 API (`src/lib/client/smbc.h`)

```text
smbc_init(c, in, in_cap, out, out_cap)       smbc_set_random(c, fn, ctx)       c->timeout_ms, c->want_credits, c->want_sign
smbc_out_pending(c, &p) / smbc_out_consumed(c, n)      smbc_input(c, data, n)      smbc_tick(c, now_ms)      smbc_closed(c)
smbc_negotiate / smbc_logon(user, domain, password) / smbc_logoff / smbc_tree_connect(unc) / smbc_tree_disconnect
smbc_create(tid, path, access, disposition, options) / smbc_close / smbc_read(tid, fid, off, len) / smbc_write / smbc_flush
smbc_querydir(tid, fid, pattern, flags) + smbc_dir_next      smbc_echo      smbc_cancel(mid)
smbc_query_info, smbc_fssize_parse      smbc_compound_begin/end/abort, smbc_related_fid
completion: void cb(struct smbc *, struct smbc_req *)   r->status (NT status), r->res.{tid, fid, size, attrs, data, count}
```

Return codes: `SMBC_NOSLOT`, `SMBC_NOCREDIT` (retry after a completion), `SMBC_NOSPACE` (drain the output first), `SMBC_BADSTATE`, `SMBC_BADARG`.
`smbc_logon` is the example of a chain: type 1, challenge, type 3, final answer, one user callback at the end.

### 7.3 Dialects, signing, compounds

The engine offers 2.0.2, 2.1, 3.0 and 3.0.2 and signs 3.x with AES-128-CMAC under the key derived from the session key (2.x with HMAC-SHA256). It
sends compound (related) requests in one frame and keeps the server's capabilities. Not in the engine: CHANGE_NOTIFY and oplock breaks, durable
handles, SMB 3.1.1, SMB3 encryption, Unicode beyond ASCII, reconnect. Signing in software is slow on this CPU (HMAC-SHA256 about 290 KB/s), so
signing is off unless the server requires it.

### 7.4 NTLMv2 on the client side

SPNEGO NegTokenInit wraps NTLM type 1; NegTokenResp wraps type 3. The client does what Windows does since the November 2026 updates:

- Type 1 is 40 bytes (flags UNICODE | REQUEST_TARGET | SIGN | NTLM | ALWAYS_SIGN | EXTENDED_SESSIONSECURITY | TARGET_INFO | VERSION | KEY_EXCH | 56 |
  128, and the VERSION structure) and is kept for the MIC.
- Type 3: `NTProofStr = HMAC_MD5(ResponseKeyNT, serverchallenge | blob)` with `ResponseKeyNT = HMAC_MD5(NTOWF, UPPER(user) | domain)`. The blob
  carries the server's timestamp and AV pairs, and when the server sent a timestamp also `MsvAvFlags` (bit 2 = a MIC is present) and a zero
  `MsvAvChannelBindings`; the LM response is then 24 zero bytes. `SessionBaseKey = HMAC_MD5(ResponseKeyNT, NTProofStr)`.
- With KEY_EXCH the session key is a random 16-byte ExportedSessionKey sent RC4-encrypted under the SessionBaseKey (`src/crypto/rc4.c`); the MIC
  (`HMAC_MD5(ExportedSessionKey, NEGOTIATE | CHALLENGE | AUTHENTICATE with a zero MIC)`) is at offset 72.
- A challenge that negotiates SIGN but lacks `MsvAvNbComputerName` or `MsvAvNbDomainName` is refused (MS-NLMP 3.1.5.1.2, `STATUS_LOGON_FAILURE`).
  ASCII names and passwords only.
- Randomness comes from a caller function (the engine has no entropy source; the ACP uses `src/lib/rng.c` seeded from a file, as the server does).

## 8. TCP/IP Services I/O with ASTs

The engine's I/O side on VMS is a thin layer (`src/lib/client/smbconn.c`) that turns the engine's two byte queues into `$QIO`s.

### 8.1 What the sockets interface does (TCP/IP Services V5.1)

- A socket is a **device socket**: `$ASSIGN` to `TCPIP$DEVICE:` (each assign creates a pseudodevice `BGn:`) then `$QIO(IO$_SETMODE)` with
  `TCPIP$C_TCP`, `TCPIP$C_STREAM`, `TCPIP$C_AF_INET`; this needs **LOG_IO** (the ACP has full privileges). A socket made by the C library works
  unprivileged: `decc$get_sdc(fd)` gives its channel.
- **Connect = `IO$_ACCESS`** with the remote address in an item list; TCP connect times out after 75 s, and a failed socket must be deallocated
  and recreated. Errors: `SS$_CONNECFAIL`, `SS$_TIMEOUT`, `SS$_UNREACHABLE`, `SS$_REJECT`, `SS$_FILALRACC`.
- **`IO$_READVBLK`** completes when no more data is buffered or the user buffer is full; data that did not fit stays queued. **`IO$_WRITEVBLK`**
  blocks while the transmit buffer is full; a buffer list gathers header and frame in one write. `TCPIP$C_MSG_NBIO` fails instead of blocking.
- **`IO$_DEACCESS`** closes and deletes the socket; queued data is sent first; `IO$M_SHUTDOWN` half-closes. TCP/IP Services forces a 2-minute linger.
- IOSB for these functions: word status, word byte count, longword details.

### 8.2 Behaviour (DEC C V6.4, unprivileged account, against `smbd` on the same VAX)

| Question | Result |
|---|---|
| AST completion on a socket `$QIO` | works for read, write and DEACCESS; `sys$qio(0, chan, func, &iosb, ast, slot, ...)`; `sys$setef` from the AST wakes `SYS$WFLOR` |
| Write | `$QIO` returns at once; IOSB `SS$_NORMAL` and the **full byte count** |
| **Partial reads** | a read into an 8-byte buffer returns exactly 8 bytes per completion; a 1024-byte buffer returns **everything that has arrived**: three 72-byte answers came back as one 216-byte completion, so the engine accepts several frames per read |
| **Several writes outstanding** | three back-to-back `$QIO` writes completed in the order issued, each with its full count |
| `$CANCEL` of a pending read | the read AST runs with IOSB `SS$_CANCEL` (0x0830), count 0 |
| Peer closes | a read completes with `SS$_LINKDISCON` (0x20EC); the count field then holds no byte count; **a second read completes at once with the same status**: treat it as end of stream and never re-post a read after it |
| Write after the peer's close | **accepted** (the peer's FIN only half-closes; the failure shows later as a reset), so a client cannot rely on a write error to notice a dead peer: keepalive and the request deadlines do |
| `IO$_DEACCESS` with an AST | completes; IOSB can be `0x20DC` after the link disconnected: not an error |
| Event flags | `LIB$GET_EF` returns flags in one cluster (62 and 63), so one `SYS$WFLOR` waits on them; `SYS$SETIMR` as a timeout flag works |
| Quotas (ASTLM 100, BIOLM 100, BYTLM 38784) | one read and a few writes in flight use none measurable |

### 8.3 How `smbconn.c` uses it

1. **One read outstanding, one write outstanding.** The read buffer is the engine's input buffer tail; the completion hands what arrived to
   `smbc_input` and re-posts; the write takes `smbc_out_pending` and its completion calls `smbc_out_consumed(count)` (loop on a partial count).
2. **AST routines only record the completion** (the IOSB is the truth) **and wake the mainline** (`$SETEF`/`$WAKE`); the mainline calls the engine,
   which is not re-entrant, so there is no AST-versus-mainline race. In the ACP the mainline is the hibernate loop that dequeues the IRPs.
3. **`SS$_LINKDISCON` or any failure status calls `smbc_closed()` once**; no further read is posted. The ACP then fails every outstanding IRP and
   starts reconnect from the saved mount identity.
4. **Timeouts** are driven by `$SETIMR` calling `smbc_tick(now)`. Cancelling a request is `smbc_cancel` (SMB2 CANCEL), not `sys$cancel`, which
   would kill the shared read.
5. **Keepalive** (`SO_KEEPALIVE` with the TCP/IP keepalive options, as `smbd` does) frees the ACP when a server vanishes.

## 9. Private mounts

`SMBCTL MOUNT //host/share [user [password]]` makes a **private** mount, like the stock `MOUNT`: the `SMAn:` unit belongs to the user's job, the
logical name `SMB$<host>-<share>` is in the job table, and the mount ends with the session. `/SYSTEM` (the caller's *authorized* SYSNAM) makes a
public mount: any process can use the unit and the logical name is in the system table. `/GROUP` is parsed and refused as not implemented. `SHOW
MOUNTS` shows each mount's scope (`private user=...` or `system`), and for a unit allocated to someone else one line only. `tools/SMBC_STARTUP.COM`
and anything that must outlive a job use `/SYSTEM`.

A stock private mount: the device is allocated to the job that mounted it; the mount-list entry (MTL) is on the job's list, so `DISMOUNT` finds it
without privilege and the job's rundown dismounts it; `VCB$B_STATUS` has neither `VCB$M_SYSTEM` (0x80) nor `VCB$M_GROUP` (0x40).

**What the code does** (`src/ctl/smbmount.mar` `SMB_MOUNT(unit, label, private)`, `smbdriver.mar`, `smbctl.c`, `smbctl_acp.c`, `smbacpc.c`):

| Piece | Private mount |
|---|---|
| Owner | `UCB$L_PID` = the mounting process, `UCB$B_AMOD` = exec, `ORB$L_OWNER` = its UIC, under `LOCK_IODB`, **before** the volume is built. This is an implicit allocation: no `DEV$M_ALL` and no extra reference, so the mounted volume's reference is the only one, the stock `DISMOUNT` drops it and the unit is deleted, and `DEALLOCATE` of a mounted unit is refused. |
| Volume | `VCB$B_STATUS` without `VCB$M_SYSTEM` (`SHOW DEVICE/FULL`: `Mount status Process`) |
| Mount list | the MTL is queued on the **job** list (an unused head is made an empty queue); `CTL$GQ_MOUNTLST` is not used |
| Logical | `SMB$<HOST>-<SHARE>` in `LNM$JOB`, exec mode, defined by SMBCTL once the tree is connected (`acp_job_logical`); the ACP skips the system logical (`SM_MF_PRIVATE`). `DISMOUNT` does not remove it: it lingers, harmless because unit numbers are never reused, until the job ends or the same share is mounted again. |
| Driver | `SM_FDT_MNTDMT` admits the owner of the unit, a process with CMKRNL enabled (SMBCTL's mount window), or MOUNT and OPER |
| Privileges | the mount window enables CMKRNL **and WORLD**: the mount `$WAKE`s the hibernating ACP and, when it fails, `$DELPRC`s it, and the ACP is a detached `[1,1]` process. Without WORLD the mount times out and leaves an orphan ACP. |
| Failed logon | `acp_dismount_unit(unit, private)` does `$ASSIGN`, `$DISMOU`, `$DASSGN` in the process; a spawned `DISMOUNT` does not find a private mount |
| ACP | the mount block carries the owner UIC (`MC.OWN`); the ACP stays a `[1,1]` process, one per mount |

**Lifetime.** A private mount ends with the session: the stock rundown walks the job's MTL list and calls `IOC$DISMOUNT`, so the unit is deleted and
the ACP ends. A mount that failed to log on is cleaned up at once. **Privacy.** The ACP and driver enforce nothing per request; the allocation is the
boundary. A second login of the same user gets `SS$_DEVALLOC` from `ALLOCATE`, `DISMOUNT` and `$ASSIGN`, and `SHOW MOUNTS` says "a private mount of
another user (not shown)". Users with `SHARE` or `BYPASS` can still reach the unit, as with any allocated disk.

**`SMBCTL`'s privileges.** `SMBCTL.EXE` is installed `/OPEN/HEADER/SHARED/PRIVILEGED=(CMKRNL,WORLD,READALL)` so an unprivileged user can mount privately
and read the seed file. SYSNAM is not installed: `/SYSTEM` is checked against the caller's **authorized** privileges (`acp_authorized`, from
`JPI$_AUTHPRIV`), `/GROUP` likewise needs GRPNAM. `INSTALL` refuses a traceback image as privileged (`IMGTRACED`), so the `smbctl` target links
`/NOTRACEBACK`, and `SMBC_STARTUP.COM` does the `REMOVE` and `ADD` at every start.

- `acp_priv_drop()` runs at the start of `main` and drops everything with `$SETPRV`. `acp_priv(1, ACP_P_MOUNT)` (CMKRNL and WORLD) is enabled
  only around `SMB_MOUNT`, and `acp_priv(1, ACP_P_SEED)` (READALL) only around `smb_random_init()` in `entropy_ready`. The READALL mask is built
  from `union prvdef` (the V7.3 C header has no `PRV$M_READALL`).
- The seed file is readable only by the service identity, so `SHOW SHARES` reads `SEED.HEX` in the short READALL window. A per-user or public client
  seed would be wrong: the exported session key depends on it.
- The installed image runs user-typed arguments, so every parsing path is bounded. `SHOW MOUNTS` and `SHOW STATUS` find the units with
  `$DEVICE_SCAN` (`acp_next_unit`, pattern `*SMA*`), because clone numbers are never reused.

**Limits.** `/GROUP`; the logical left in the job table after `DISMOUNT`; job-mates (a subprocess of the owner) are refused like other users, because
the owner test compares process IDs, not jobs; the ACP does not check which process sends a request.
