# smbd on OpenVMS: installation and administration

`smbd` is an SMB 2.0.2 file server for OpenVMS VAX 7.3 over TCP/IP Services. This is the
administrator's manual: what is installed where, how the account is created, how the shares and users are managed with `SMBCTL`, how a user
becomes a VMS user, and how to run, update and remove the service. Design background:
sections 8 to 12 (architecture, file formats, identities).

The service is installed with the PCSI kit (`kit/SMB_INSTALL.TXT`): it creates the account `TCPIP$SMB`, its directories and
the TCP/IP Services service `SMBD` on port 445, enabled at boot. `SMBCTL` administers the registries (`SMBD$SHARES`, `SMBD$USERS`).

**Logs:** each run procedure purges to 10 versions of `SMBD.LOG` and `SMBD.ERR` as a connection starts (one version per connection, so only the last
few are kept; a log still in use is left). The files have **no** version limit: with one, a connection that stays open holds the oldest version, no new
log can be created, and every new connection dies with `RMS-E-FLK`. To keep more while chasing a problem, raise the `/KEEP` in the run procedure.

## 1. What goes where

| Purpose | Location |
|---|---|
| Build tree | wherever you build (`[.SRC]`, `[.PROBE]`, `[.KIT]`; `vms.build.json`, `docs/BUILDING.md`) |
| Service home: image, `SMBCTL`, run procedure, configuration | `SYS$SYSDEVICE:[TCPIP$SMB]` |
| Logs (`SMBD.LOG`, `SMBD.ERR`) | `SYS$SYSDEVICE:[TCPIP$SMB.LOG]` |
| Shares | wherever `SHARES.DAT` says (a directory tree per share) |

Files in the service home, and who may touch them (the installer sets this):

| File | Content | Protection (S,O,G,W) | Service account |
|---|---|---|---|
| `SMBD.EXE`, `SMBCTL.EXE`, `SMBD_AUX_RUN.COM` | image, control program, run procedure | `RWED,RWED,RE,RE` | world read/execute |
| `USERS.DAT` | the **user mapping file** (holds NT hashes) | `RWED,RWED,,` | read, through an ACE |
| `SHARES.DAT` | the **share registry** | `RWED,RWED,,R` | read, through an ACE |
| `SEED.HEX` | entropy seed (128 hex digits, rewritten by the server) | `RWED,RWED,,` | read and write, through an ACE |
| `[.LOG]` | `SMBD.LOG`, `SMBD.ERR` | owned by the service account | owns it, writes |

> **`USERS.DAT` and `SHARES.DAT` are sensitive.** `USERS.DAT` holds each account's **NTLM hash** (the NT hash of its share password). The hash is
> all a client needs to log on to this server, and anyone who can read it can also try to crack the password, which may be reused elsewhere. Only
> the installer's account (to administer) and the `smbd` service identity (to read) may be able to read the file: no group or world access, and no
> other account or process. `SHARES.DAT` names every share root on the system and should be treated the same way. The same goes for every older
> **version** of either file (`SMBCTL` purges them), a copy, a backup or a printout. Never copy them to a place others can read, never mail or
> paste them, and keep them out of ordinary backups. If one was exposed, change the passwords of the accounts it lists (`SMBCTL SET USER name /PASSWORD`) and treat
> the old password as known.

**Who owns what, and why it is an ACL.** `[TCPIP$SMB]` is owned by whoever installs, **not** by the service
account: the service only *reads* its configuration and must not be able to rewrite it (it is the one process
that talks to the network). The directory carries two ACEs for the service account's UIC:
`(IDENTIFIER=[3655,7],ACCESS=READ+EXECUTE)` on the directory itself and
`(IDENTIFIER=[3655,7],OPTIONS=DEFAULT,ACCESS=READ)`, which VMS copies onto **every file created in the
directory** (the ACE survives a copy and a rename). So when an administrator edits
`USERS.DAT` with `SMBCTL` (which writes a new file and renames it over the old one, so the new file belongs to
that administrator) the service can still read it, and nobody else can: **no group access**, because the UIC
group `[3655,*]` (`TCPIP$AUX`) is shared with other TCP/IP Services accounts, and `USERS.DAT` holds hashes
that are as good as passwords for this server. Check with `DIRECTORY/SECURITY SYS$SYSDEVICE:[TCPIP$SMB]`:
every file should show `(IDENTIFIER=[TCPIP$AUX,TCPIP$SMB],ACCESS=READ)`.

**Administrators** (who run `SMBCTL`) need write access to `[TCPIP$SMB]`: use an account with `SYSPRV`, or add
a rights identifier of your own to the directory ACL (`SET SECURITY/CLASS=FILE/ACL=(IDENTIFIER=SMB_ADMIN,
ACCESS=READ+WRITE+EXECUTE+DELETE) SYS$SYSDEVICE:[000000]TCPIP$SMB.DIR`, and a `DEFAULT` ACE with the same
identifier so new files are theirs to edit too). Membership of the service account's UIC group does **not** give it.

**Logical names.** The two names that `smbd` and `SMBCTL` share are the databases they read and edit, named
like the TCP/IP Services NFS server's own (`TCPIP$PROXY`, `TCPIP$EXPORT`: `<facility>$<database>`, each the file,
in the **system** table, **executive** mode):

| Name | Value | Scope |
|---|---|---|
| `SMBD$SHARES` | the share registry file | system table, executive mode (`SMBCTL` finds it from any administrator's process); **also** defined as a process logical by `SMBD_AUX_RUN.COM`, so the service does not depend on the startup procedure having run |
| `SMBD$USERS` | the user mapping file | the same |

Everything else is local to the process that needs it and is **not** defined system-wide: the run procedure
(`SMBD_AUX_RUN.COM`) defines them with `DEFINE/PROCESS`. `SMBD_ENTROPY_SOURCE` (required;
the seed file), `SMBD_AUX_SERVICE=1` (take the connection the TCP/IP auxiliary server hands over),
`SMBD_MODEL` (the model string a Mac shows as the server icon, default `VMS`; `tools/macicon/` builds the VAX icon for it, once per Mac), `SMBD_NAME`,
`SMBD_SIGNING` (`required`: refuse unsigned sessions; default: negotiated), `SMBD_VERSION_NAMES` (section 9.4), `SMBD_WRITABLE` (every share writable: for trials only).
`SMBD_USER`, `SMBD_HASH_FILE`, `SMBD_ROOT`, `SMBD_SHARE` and the options `-u -P -H -r -s -w` are the
standalone/test forms and are **refused by the installed service**, which takes identities from `SMBD$USERS` only.

## 2. Accounts and identities

An SMB logon is checked against a line of `USERS.DAT`:

```text
! ntname   ntowf (MD4 of the UTF-16LE password, 32 hex)   vmsuser | -
alice      8846f7eaee8fb117ad06bdd830b7586c               ALICE
bob        0123456789abcdef0123456789abcdef               BOBV
dave       00000000000000000000000000000001               -
```

- Only accounts in the file can log on; names match without regard to case. The **VMS user is
  always written down** (never derived from the SMB name); `-` means the session acts as the
  service account itself (no impersonation), which is for labs.
- After the password proof verifies, `smbd` makes the process act as the VMS user
  (`$PERSONA_CREATE`/`$PERSONA_ASSUME`, section 10). From then on VMS checks every
  access against that user's UIC and rights, and files the client creates are owned by them.
  If the persona cannot be made (no `IMPERSONATE`, no such user) **the logon fails**.
- The NT hash is an authentication secret equivalent to the password for this server. Make it with
  `SMBCTL` (prompts, no echo) on another machine (the NT hash is the MD4 of the UTF-16LE password); never put a password on a
  command line or in a repository.

## 3. Creating the service account

Run as a VMS system manager before `SET SERVICE`. The account is a restricted network-service
account (interactive, batch and remote login disabled), **with the `IMPERSONATE`
privilege** if users are to be mapped to VMS users. Choose an unused, non-system UIC and a
password that is not stored anywhere (the account never logs in).

**Set the default directory first:** `SET DEFAULT SYS$SYSTEM`, then `RUN AUTHORIZE`. AUTHORIZE looks for
`SYSUAF.DAT` in the default directory (unless the logical `SYSUAF` is defined, which it is not on the target:
`SHOW LOGICAL SYSUAF` says no translation). From any other directory it reports
`%UAF-E-NAOFIL, unable to open system authorization file (SYSUAF.DAT)` and asks *Do you want to create a new
file?* -- answer **No** (a Yes makes an empty user authorization file in that directory, not the real one).
The kit's installer does this itself: it checks that `SYS$SYSTEM:SYSUAF.DAT` is there, runs every AUTHORIZE
with `SET DEFAULT SYS$SYSTEM`, and restores your default afterwards.

```text
$ SET DEFAULT SYS$SYSTEM
$ RUN SYS$SYSTEM:AUTHORIZE
UAF> SHOW [3655,*]                          ! is the group unused?
UAF> ADD TCPIP$SMB /UIC=[3655,7] /DEVICE=SYS$SYSDEVICE: /DIRECTORY=[TCPIP$SMB] -
_UAF> /OWNER="SMB VMS service" /ACCOUNT=TCPIP /PASSWORD=<site-generated-password> /NOPWDEXPIRED -
_UAF> /NOINTERACTIVE /NOBATCH /NOREMOTE /NETWORK -
_UAF> /FLAGS=(RESTRICTED,NODISUSER,NOCAPTIVE,LOCKPWD) /LGICMD=NL: /ENQLM=2000 -
_UAF> /PRIVILEGES=(NOALL,NETMBX,TMPMBX,IMPERSONATE,SYSPRV) -
_UAF> /DEFPRIVILEGES=(NOALL,NETMBX,TMPMBX,IMPERSONATE)
UAF> SHOW TCPIP$SMB/FULL
UAF> EXIT
$ CREATE/DIRECTORY SYS$SYSDEVICE:[TCPIP$SMB]     /OWNER_UIC=[3655,7]
$ CREATE/DIRECTORY SYS$SYSDEVICE:[TCPIP$SMB.LOG] /OWNER_UIC=[3655,7]
```

- `/LGICMD=NL:` is required: without it the process dies with `%DCL-E-NOCMDPROC` and clients connect
  and receive nothing. `NOALL` clears privileges inherited from the local AUTHORIZE default before
  the listed ones are added; check in `SHOW` that both the *authorized* and *default* lists hold
  `NETMBX`, `TMPMBX` and `IMPERSONATE`, and that only the *authorized* list also holds `SYSPRV`.
- `IMPERSONATE` is the one powerful privilege. Without any mapped VMS users (every line `-`)
  leave it out (`NOIMPERSONATE` below). `SYSPRV` is **authorized but not default**: `$PERSONA_CREATE` of a mapped user needs it (measured: `SS$_NOSYSPRV`
without), and `smbd` switches it on only around that call. The byte-range locks (section 6a) need no privilege; `ENQLM` (2000) is the lock quota they need. `SECURITY`, `CMKRNL`, `PHY_IO` stay off.
- If a soak test fails on quota, raise `BYTLM`, `FILLM`, `ASTLM`, `BIOLM` or `DIOLM` after reading
  the failure status (RMS block I/O uses the I/O limits).
- The account's default device and directory must exist and be owned by it, or the auxiliary
  server rejects the connection.

## 4. Installing

Use the PCSI kit (`kit/SMB_INSTALL.TXT` has the details):

```text
$ PRODUCT INSTALL SMB /SOURCE=<directory with the kit>
```

It needs a system manager account (`SYSPRV`, `CMKRNL`, `OPER`, `SYSNAM`, `CMEXEC`, `LOG_IO`, `PHY_IO`). It does what section 3
describes by hand: creates `TCPIP$SMB` (a restricted network-service account with `IMPERSONATE`, never a login), creates
`[TCPIP$SMB]` with the ACL of section 1 and `[.LOG]`, copies the images and procedures, generates the user and share registries
and the random seed (kept on upgrade; from a file you supply, see "The entropy seed" below), defines the logicals, puts `SMBCTL` into the system command tables, defines and enables the
service `SMBD` on port 445, and adds the startup block to `SYSTARTUP_VMS.COM`. `PRODUCT REMOVE SMB` takes the service and the
command-line verb out and leaves the account, the directory and the site configuration.

The service definition, if you make it by hand:

```text
$ TCPIP
TCPIP> SET SERVICE SMBD /PORT=445 /PROTOCOL=TCP -
_TCPIP> /USER_NAME=TCPIP$SMB /PROCESS_NAME=TCPIP$SMBD -
_TCPIP> /FILE=SYS$SYSDEVICE:[TCPIP$SMB]SMBD_AUX_RUN.COM /LIMIT=8
TCPIP> ENABLE SERVICE SMBD
TCPIP> SHOW SERVICE SMBD /FULL
```

`SET SERVICE` replaces the whole definition and identifies a record by more than its name: to change the port, disable and delete
the service (`SET NOSERVICE SMBD`) and define it again with every qualifier. `/ACCEPT=HOSTS=(<ip>)` limits the sources;
`/LOG_OPTIONS=(ACCEPT,ERROR,EXIT_CLEANUP)` logs the auxiliary server's side (disable and re-enable to apply). A failed start can
leave `Active: n` counting against `/LIMIT`: `DISABLE` then `ENABLE` clears it. Before opening port 445 to anyone, review
`SMBCTL SHOW USER` and `SMBCTL SHOW SHARE` and remove the accounts and shares you do not want served.

### The entropy seed

VMS has no random device. `smbd` refuses every connection unless the file named by `SMBD_ENTROPY_SOURCE` (`[TCPIP$SMB]SEED.HEX`) holds
at least 64 hex digits. Nothing is shipped. What the installer does when you give it nothing is only a bootstrap: it samples the clock
across a work loop, which on an emulated machine is as unpredictable as the host's scheduling. It says so (`%SMB-W-WEAKSEED`). For
anything that matters, supply the seed.

**Option A: a seed made on a machine you trust (preferred).** On a machine with `/dev/urandom` that is not the VAX:

```text
$ umask 077
$ head -c 48 /dev/urandom | od -An -vtx1 | tr -d ' \n' > SEED.TXT; echo >> SEED.TXT
```

Move the file to the VAX over a channel that is encrypted or physically controlled: not telnet, not FTP, not an unencrypted share. A
simulator disk image, removable media or a console transfer will do. Then name it before the install:

```text
$ DEFINE/SYSTEM SMB$SEED_FILE SYS$LOGIN:SEED.TXT
$ PRODUCT INSTALL SMB /SOURCE=<directory with the kit>
```

(`PRODUCT` does not pass process logicals on to the install procedure, so the name goes in the system table; the installer deassigns it
after it has used the file.)

On an installed system, or to replace a seed later, run the procedure the kit installs:

```text
$ @SYS$SYSDEVICE:[TCPIP$SMB]SMB_SEED SYS$LOGIN:SEED.TXT
```

Then erase your copies on the other machine too (`rm -P` is not enough on a journaling file system or an SSD; keep the file on a RAM
disk or an encrypted volume if that matters to you).

**What happens to the seed.** `SMB_SEED` (the installer calls it) runs `SMBD -I`, which turns the digits, mixed with the system state
through the server's HMAC-SHA256 generator, into `SEED.HEX` as a fixed 129-byte Stream_LF file. It then purges every older version of
`SEED.HEX` with `/ERASE`, sets the file to erase its storage when deleted, allows the service account `READ+WRITE` through an ACE
(nothing else), and deletes **every version** of the file you supplied with `/ERASE` (not the copies you made elsewhere).

The server **uses the seed up**. After seeding the generator on each connection it draws a new 64-byte seed from it and overwrites
`SEED.HEX` in place: the same block, no new version, so the seed you supplied does not survive the first connection, and no version
of the file can hold an earlier one. The new seed is the old one mixed with the system state, so it is as strong as the first and
depends on it. `SMBD_SEED_KEEP` defined (in `SMBD_AUX_RUN.COM`) turns the overwrite off, for a read-only seed disk. If the file cannot
be overwritten (the service account has no `WRITE`, or the file is an older one that is not in the 129-byte form) the connection is
served and `SMBD.LOG` says `the seed file was not replaced after use`; `@SMB_SEED SEED.HEX` repairs both.

Check that exactly one version exists: `DIRECTORY SYS$SYSDEVICE:[TCPIP$SMB]SEED.HEX;*`. **Do not back `SEED.HEX` up**: a restored
file is a seed that has been used. Exclude it from `BACKUP` saves, or generate a new seed after a restore. A new seed replaces the
old one at any time with `@SMB_SEED`, with no service restart (the file is read on every connection).

## 5. Managing shares and users: `SMBCTL`

**Online help.** `$ HELP SMBCTL` documents every command and qualifier. The kit installs it with `tools/SMB_HELP_INSTALL.COM` (build `SYS$HELP:SMBHELP.HLB` from `src/ctl/SMBCTL.HLP`, register it as an auxiliary help library `HLP$LIBRARY[_n]`; the registration is repeated at every boot by `SMBD_LOGICALS.COM` / `SMBC_STARTUP.COM`; `@SMB_HELP_INSTALL REMOVE` undoes it). Edit `SMBCTL.HLP` whenever a command changes.

`SMBCTL` edits `SHARES.DAT` and `USERS.DAT` (the logicals `SMBD$SHARES`, `SMBD$USERS`). Its commands
have the shape of the TCP/IP Services management commands (`ADD`/`SET`/`SHOW`/`REMOVE` object,
`/QUALIFIER`s, `NOxxx` to negate, keywords abbreviated to three characters). Define it with
`$ SMBCTL :== $SYS$SYSDEVICE:[TCPIP$SMB]SMBCTL.EXE` (done by `@SMBD_LOGIN`; a symbol lasts one login, so put that in
`SYLOGIN.COM`), then either one command
per line, or `$ SMBCTL` for a prompt (`SMBCTL>`; `EXIT`).

```text
$ SMBCTL ADD SHARE data DUA0:[DATA] /COMMENT="Project data" /WRITE
$ SMBCTL SHOW SHARE
$ SMBCTL SET SHARE data /NOWRITE
$ SMBCTL REMOVE SHARE data

$ SMBCTL ADD USER alice /VMS_USER=ALICE              ! asks for the password twice, no echo
$ SMBCTL ADD USER dave /NOVMS_USER                   ! acts as the service account
$ SMBCTL SET USER alice /PASSWORD                    ! a new password
$ SMBCTL SET USER alice /VMS_USER=ALICEV
$ SMBCTL SHOW USER /FULL                             ! also checks the VMS users (needs SYSPRV)
$ SMBCTL REMOVE USER alice
$ SMBCTL ADD USER bob /VMS_USER=BOB /HASH=0123456789abcdef0123456789abcdef   ! a hash made elsewhere
```

| Command | Parameters and qualifiers |
|---|---|
| `ADD SHARE` | `name root` `/COMMENT="text"` `/WRITE` (read-only by default) |
| `SET SHARE` | `name [root]` `/COMMENT=` `/WRITE` `/NOWRITE` |
| `SHOW SHARE` / `REMOVE SHARE` | `[name]` / `name` |
| `ADD USER` | `name` and `/VMS_USER=vmsuser` or `/NOVMS_USER` (one is required); `/HASH=hex32` instead of the prompt |
| `SET USER` | `name` and one or more of `/VMS_USER=` `/NOVMS_USER` `/PASSWORD` `/HASH=` |
| `SHOW USER` / `REMOVE USER` | `[name]` `/FULL` / `name` |
| `SHOW SERVER`, `HELP`, `EXIT` | |

Rules and behaviour:

- A share name is 1-79 printable characters without `\ / : * ? " < > |` and not `IPC$` (the pipe share
  is built in); the root must be an existing directory (`DEV:[DIR.SUB]`, up to 8 levels below the
  device); at most 8 shares. A comment is shown in the share list. `SMBCTL` checks that the root exists **as the
  administrator who runs it** (it warns when it cannot look). **The server does not open the root at startup**:
  every client acts as its mapped VMS user, and it is that user's own protection that decides whether the
  root can be opened (`SMBCTL-I-ACCESS` reminds you). A share whose root only one user may read, such as
  `DUA0:[ALICE.SHARE]`, is therefore fine. A line in `SHARES.DAT` that
  is not usable (bad name, bad root syntax, duplicate) loses only its own share: it is logged to `SMBD.ERR` as
  `smbd: share file ...: line N ignored`, the others are served; with no usable share at all `smbd` refuses to start.
- The VMS user is checked with `$GETUAI`: no such user is an error (`/FORCE` records it anyway), and where
  the authorization file cannot be read (no `SYSPRV`) it says so and continues. A `DISUSER` account is
  reported.
- A password is **never** accepted as a command-line word (DCL lower-cases arguments, and they land in
  history and logs): it is prompted for, or imported as an NT hash with `/HASH=`.
- Hand-written comments and layout in both files survive edits. Each edit is checked on its own with the
  server's own parser, written to a new file and renamed over the old one, and then **older versions are
  purged** (an old version of `USERS.DAT` would still hold old password hashes). Nothing is replaced when a line is rejected.
- The files are read when a connection starts, so a change applies to the **next connection**; a user
  already logged on keeps what they have until they reconnect. Removing a line stops that user at their next
  logon.
- Everything comes from `argv`, which VMS lower-cases unless quoted: keywords and names are matched without
  regard to case, so only text that must keep its case (comments) needs quotes.

## 6. How files behave

Summary of what clients see (the rules are in sections 8 to 12):

- **Reading.** Byte-exact through RMS block I/O. A `VAR`+CR record file (the VMS text file) is presented as
  CR LF text; every other format is presented as the bytes on disk.
- **Text file sizes are the same in every reply** (section 9.3). The size a client sees for a `VAR`+CR file is the size of the CR LF text it will
  read (the canonical size), not the raw end of file (up to about 1 % larger), in every listing class, CREATE, QUERY_INFO and the CLOSE of a file
  that was written, so `stat == read`. The size comes from one pass over the records, cached per `smbd` process; a listing scans at most 2 MB of
  text and no file over 4 MB (`SMBD_TSIZE_BUDGET`, `SMBD_TSIZE_FILEMAX`), and what it leaves keeps the raw size, a safe upper bound.
- **File times** (section 9.5). The server reports a file's times (creation = Files-11 creation date; write, change and access = revision date)
  and **stores both dates a client sets**: CreationTime into the creation date and LastWriteTime into the revision date, written after the final
  close. **Effect for an administrator:** a file copied to the share keeps its original dates, so VMS selection **by date** (`BACKUP/SINCE=date`
  with `/CREATED` or `/MODIFIED`, `DIRECTORY/SINCE`, `PURGE` or `DELETE` with `/BEFORE`, a site procedure that finds "new files" by creation date)
  treats it as old and will miss a file that arrived today with an old date. `BACKUP/SINCE=BACKUP` and anything keyed on the file ID or version
  number are unaffected.
- **Writing needs a `=rw` share** and, with impersonation, the user's VMS write access. A new file is
  written under a hidden temporary name (`SMBD$...TMP`) and **published when the client closes it**; a
  dropped connection or a failed write leaves nothing behind. Text (the first 4 KB are classified: valid
  text, no control characters) is stored as `VAR`+CR records, anything else as `FIX/512` with a byte-exact
  end of file. Terminators `CR LF`, `CR`, `LF CR` and `LF` all become records.
- **Versions** (section 9.4). The open's disposition decides: `FILE_SUPERSEDE` of a
  name makes a **new version**; `FILE_OVERWRITE`/`OVERWRITE_IF` (what most editors and Explorer use) and an
  in-place write **replace the same version** and add none; a new name starts at version 1. A plain name
  is the newest version and acts on the whole file: **delete removes every version, rename moves every
  version** (numbers kept). Addressing one version by name (`NAME.TYP;3`, `;0`, `;-1`, `*;*` listings, `FILE_CREATE` of
  `NAME.TYP;n`) is built but **off**: the server follows plain SMB naming until the F11V capability exists; `smbd -V`
  / logical `SMBD_VERSION_NAMES` switch it on for testing. Replacing a version never deletes it first: the old
  one is renamed aside and removed only after the new one is in place. To keep the number of versions down,
  `PURGE` at the terminal or set a limit on the share directory: `SET DIRECTORY/VERSION_LIMIT=3 DUA0:[DATA]`
  (measured: the ACP then deletes the oldest version when a new version is entered).
- **Editing in place** is possible for non-record files (random writes, appends, extending, as an RMS block
  read-modify-write); a text (record) file cannot be patched, only replaced as a whole. An extension of the file is the new end of file at once, for the open that made it (its read view is reopened) and for any open that follows (the writer is closed and opened again, because RMS block I/O moves the end of file in the header only at close); a shrink to a non-zero size is refused (`STATUS_NOT_SUPPORTED`), truncate to zero works.
- **Directories** are created and removed (a non-empty one is refused). A new directory gets the same protection as
  a file made by the service (the process default, normally `(RWED,RWED,RE,)`: nothing for the world), with the
  Delete right the owner needs to rename or remove it later. (VMS itself would give a new directory group write
  and world read; the server sets it back, so a user's new directory is no more readable than the files in it.)
- **Names** must be valid ODS-2 (`NAME.TYPE`, each 1-39 of `A-Z 0-9 $ - _`, one dot, no spaces); others
  are refused with `STATUS_OBJECT_NAME_INVALID`. Names are shown in lower case; matching ignores case.
  **A leading dot is the exception** (below).
- **Names that begin with a dot** (`.bashrc`, `.config/`, rsync's temporary `.name.AbC123`; `src/lib/vmsdot.c`, VMS backend only). ODS-2 has no empty name
  part, so such a name cannot be stored as it is. The server stores the leading dot as **`$`**: `.Xresources` is `$XRESOURCES`, `.git` (a directory) is
  `$GIT`, and **a stored name that begins with `$` is shown to clients as `.`**: `$XRESOURCES` is listed as `.xresources`. Every other dot of such a name
  except the last becomes `$` too, because ODS-2 allows one dot (the last separates the type): `.foo.txt` is `$FOO.TXT`, and rsync's temporary name
  `.plain.txt.Qld2y3Ehai` is `$PLAIN$TXT.QLD2Y3EHAI`. A name that does not begin with a dot is not changed (`a.b.c.txt` is still refused). Limits:
  - the stored name must still be a legal ODS-2 name (39 + 39 characters, `A-Z 0-9 $ - _`), so `.my file` is refused as before;
  - macOS **AppleDouble** files (`._name`) are **not** mapped and stay refused (they would litter the share);
  - a name that begins with a dot and has further dots (`.a.b.c`) is **not shown as it was created** (`$A$B.C` is listed as `.a$b.c`): the extra dots
    cannot be recovered. A rename or a lookup by the original name still finds it. A directory cannot hold a dot (`.foo.d` as a directory is refused);
  - a name made with a leading `$` (`$foo`) is the same file as `.foo`: it is listed as `.foo`. VMS files that really begin with `$` look like dot files
    to SMB clients;
  - a wildcard pattern is mapped the same way (`.x*` matches `$X...`), and a listing with the pattern `*` shows them all.
  The SMB name rules allow a leading dot (MS-FSCC 2.1.5.2: every character but `" \ / : | < > * ?` and controls is legal); the ODS-2 limit is
  VMS's own, so the mapping lives in the VMS backend only (`vmsdot.c`, used by `fsb_vms.c`).
  The macOS `rsync -r` works against a mounted share.
- **Renaming a file that is still being written.** macOS closes a file late, so `rsync` (which writes `.name.RANDOM` and renames it) renames a file that is
  still open and not yet on the disk (a *stage*). The rename changes the name the stage will be published as (`fsw_retarget`); an existing target is
  refused unless the rename replaces it, as for a file on the disk. A delete of such a file by name is still refused.
- **Free space** (what a client's "disk free" shows: filesystem information classes 3 and 7, `src/smbd/smb2.c`). Always in 512-byte units, one
  sector per allocation unit, total and free **blocks of the share root's volume** (`F$GETDVI` `MAXBLOCK` and `FREEBLOCKS` through `SYS$GETDVIW`; on the host
  `statvfs`), except that a **disk quota smaller than the volume is reported as the size**. The **caller's**
  free count (class 3, and class 7's `CallerAvailableAllocationUnits`) is what the user's disk quota still allows on that volume (permanent quota and overdraft
  less usage, never more than is free; `0` without a quota record; the free count when quotas are off or `EXQUOTA` is held): the ACP's "examine quota", which
  needs no privilege for one's own record (`quota_left`, `fsb_vms.c`). Class 7's actual count is the volume's, unless the quota is the size: then it is the caller's count too (no count may exceed the total). With the
  volume's size and the quota's free count, macOS showed a user with a 1 GB quota on a 256 GB volume a disk that was 100% used. **The figures are never made up:** if the volume cannot be queried (no device, a failed
  completion, zero total, free above total) the query is answered with an error status (`STATUS_IO_DEVICE_ERROR`, or `STATUS_ACCESS_DENIED` for a privilege
  failure). Every query first selects the queried handle's own share (a connection with two shares on different volumes gets each volume's figures), and only
  classes 3 and 7 ask the volume: the label, the attributes and the sector geometry answer without it. The client sees exactly `F$GETDVI("DUA0:","MAXBLOCK")` and `"FREEBLOCKS"` of the volume without a quota. **Deliberately not done:** reporting in cluster-size units (one 512-byte block per unit is exact and
  needs no rounding rule; do it only for a demonstrated client problem, after checking the cluster-size DVI item on the target); counts beyond 32 bits (the wire has
  room for 64 bits, the backend counts are `u32`, and the host clamps at `0x7fffffff`: a portable 64-bit count must be designed and tried with VAX C); caching
  (free space is read at every query; cache only if profiling shows a need).
- **A share root the user may pass through but not read** (a volume's `[000000]` for an ordinary user): listing it is refused, names below it work, and an
  open for attributes only succeeds so that the volume's size can be asked (nothing of the directory is told). Access follows the VMS rules with the account's
  default privileges.
- Byte-range locks: supported between SMB clients of this server (section 6a); not oplocks or leases. Not supported: alternate data streams (probes answer correctly and cheaply), shrinking
  a file, security descriptors, change notification, SMB 3.

## 6a. Byte-range locks: the LOCK bridge

**Limits of the implementation:** a lock group scope instead of system-wide (6a.3, choice 2); a lock costs about 15 to 20 lock manager locks (6a.4, limits and costs); a quota-exhausted connection answers `STATUS_INSUFFICIENT_RESOURCES` and nothing more.

Scope: SMB2 LOCK between SMB clients of this server, and, for sequential files with fixed-length records, RMS record locks that local VMS programs see (6a.8). Oplocks and leases are **not** part of this design (the server grants none; see the interaction note at the end).

### 6a.1 What the specifications require

- **Request** ([MS-SMB2 3.3.5.14](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/a2f8b1cc-ebe0-4378-9da9-4e25de5c628f)): the open is found by FileId (`STATUS_FILE_CLOSED` if not found); the first element decides lock or unlock for the whole array. Lock sequence replay checking applies only to durable, resilient or persistent opens and multichannel (none here), so the sequence field is ignored.
- **Locks** ([3.3.5.14.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/670c7eda-e683-4923-9477-414303959613)): an unlock element in a lock array is `STATUS_INVALID_PARAMETER` (earlier locks stay); a conflict with `FAIL_IMMEDIATELY` is `STATUS_LOCK_NOT_GRANTED` **and the locks this request took are released**; more than one element without `FAIL_IMMEDIATELY` on every element SHOULD be `STATUS_INVALID_PARAMETER`. Shared: other opens may read and take shared locks, nobody writes the range. Exclusive: no other open reads, writes or locks it.
- **Unlocks** ([3.3.5.14.1](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/79eb3c91-563b-4d48-a51c-0974f9d144f8)): a lock flag in an unlock array is `STATUS_INVALID_PARAMETER` (earlier unlocks stay); a failing unlock stops the array. `FAIL_IMMEDIATELY` is ignored.
- **Object store** ([MS-FSA 2.1.5.8 lock](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/369103ec-a8af-452b-8006-aff07b925b61), [2.1.5.9 unlock](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/84e68de6-31a6-4cba-afd4-00b1bac6d1a2), [2.1.4.10 conflict rule](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/124bb289-eeef-4653-b9c6-4fb93dd07a21)): a directory is `STATUS_INVALID_PARAMETER`; a range that wraps past 2^64 is `STATUS_INVALID_LOCK_RANGE`; length 0 is legal; a lock that conflicts and does not fail immediately **waits** until the range is free, the owner open closes, or the request is cancelled (`STATUS_CANCELLED`); an unlock must match offset, length (and the owner) **exactly**, else `STATUS_RANGE_NOT_LOCKED`.
- **The conflict rule** (the one rule to implement, for locks and for reads/writes): ranges overlap by their first and last byte; (offset 0, length 0) never overlaps anything. An overlapping *exclusive* lock of another open blocks every access (read, write, lock). An overlapping *exclusive* lock of the **same** open blocks only a new *exclusive lock* (so a shared lock over your own exclusive one succeeds, and an exclusive over your own exclusive fails). An overlapping *shared* lock (any open, own included) blocks accesses with exclusive intent: writes and exclusive locks. Reads are never blocked by shared locks. A failed read or write is `STATUS_FILE_LOCK_CONFLICT`.
- **Closing an open releases every lock it holds** (2.1.5.5), as do logoff, tree disconnect and a lost connection.

### 6a.2 Other implementations

| | Locks | Reads and writes | Waiting locks | Where the state lives |
|---|---|---|---|---|
| Windows (the spec) | exact ranges, 64-bit, rules above | checked against the list (mandatory) | wait, no timeout; CANCEL | the object store |
| Samba | the same rules ("Windows lock semantics": read-read never conflicts; pending locks are not conflicts) | checked when no oplock covers the file (`strict locking = auto`); `FILE_LOCK_CONFLICT` | queued, retried when a lock is released, cancel supported (retry code reworked in 2019, bug 14113) | `brlock.tdb`, shared by all `smbd` processes; also mapped to POSIX locks so local programs see them |
| illumos in-kernel SMB | the same list model | checked | waits a bounded time (its comments say about 200 to 300 ms before failing a SMB1-style request) | kernel lists per file |

### 6a.3 What VMS offers, and what it does not

- **No native byte-range lock on a file.** RMS block I/O does no locking at all; RMS record locks exist only for record I/O, and `FAB$M_UPI` turns even those off. A local VMS program does not see the lock manager locks of 6a.4. (Samba on Unix maps to `fcntl` so local programs see locks; VMS has no byte-range equivalent.) What VMS does have is record locks, which `smbd` can take itself for the files whose records have fixed positions: 6a.8. For every other file **the locks are between SMB clients of this server**, like the share modes.
- **Every connection is its own process** (one `SMBD.EXE` per connection), so the lock state must be shared between processes. The VMS **distributed lock manager** is the native tool: `$ENQ` / `$DEQ` / `$ENQW`, lock modes NL, CR, CW, PR, PW, EX with the standard compatibility matrix, `LCK$M_NOQUEUE` (fail at once: `SS$_NOTQUEUED`), parent locks, completion and blocking ASTs. **A dead process's locks are released by the system**, so no cleanup list is needed for a crashed connection.
- Resource names are up to 31 bytes. By default a resource is private to the **UIC group** of the process, and that is the scope used: every connection process of the service runs in the service account's group and takes its locks in the service's own persona (not the mapped user's), so all connections see each other's locks whoever they serve, and no privilege is needed (decision 2, 6a.7). Locks of two service accounts (a second test listener) are separate. System-wide locks (`LCK$M_SYSTEM`, `SYSLCK`) would add nothing and were dropped.

### 6a.4 The design

**One byte-exact range model, in the client's byte space.** The lock is a logical claim on a range of the bytes **the client sees**. It is not mapped onto disk blocks, so there is no 512-byte profile, no format gate and no raw-only restriction: a text file (a record file shown as canonical text) can carry locks too, in its canonical byte offsets. Windows applications depend on byte-exact ranges (SQLite locks single bytes at 1 GB, Office locks a few bytes at the start), and a block-granular lock would make unrelated locks conflict with each other.

**Lock domain = the file object, identified by its Files-11 identity.** The key is the volume (the share root's device) and the file ID the backend already reports (`fsb_info.id_lo/id_hi`: file number, sequence, relative volume), so a rename of the file keeps its locks and a name that is replaced by a new version starts a new domain (an open that holds the old version keeps the old domain, as with the file itself). A staged file that is not published yet has no other user: **its locks are kept in the open only** (no lock-manager calls), and they end at the close with the open.

**Only participants keep state.** An open that never sends LOCK has no table; the table is allocated at its first LOCK and freed at its close. A file nobody locks has no resource in the lock manager (resources exist only while a lock holds them) and no entry in the host's table. The only cost for everyone else is the probe on a read or write (below).

**Per-open state (portable, in `smb2.c`):** a small table of the open's own locks `(offset, length, shared or exclusive)`. It implements what is the open's alone: the exact match for an unlock, the same-open rules of the conflict rule (exclusive over own exclusive refused, shared over own exclusive allowed, exclusive over own shared refused), the roll-back of a failed array, a count limit (`MAXLOCKS` per open, `STATUS_INSUFFICIENT_RESOURCES` beyond), release at close, tree disconnect, logoff and connection end.

**Cross-open state (backend, `fsb_lock_*`):** only the conflicts **between different opens** go to the backend. Interface (new in `fsb.h`; the host build keeps an in-process table because the host server is one process; the VMS build uses the lock manager):

```
u32  fsb_lock_attach  (fileid_lo, fileid_hi, path, struct fsb_lk **out)   /* open the lock domain of a file; path: for the records, 6a.8 */
u32  fsb_lock_range   (lk, off, len, exclusive, wait)               /* ST_OK, ST_LOCK_NOT_GRANTED, ST_PENDING (wait set) */
u32  fsb_lock_poll    (lk)                                           /* a pending range: ST_OK when it is granted, ST_PENDING */
u32  fsb_lock_release (lk, off, len, exclusive)                      /* the exact range */
u32  fsb_lock_access  (lk, off, len, write)                          /* a read or write of another open: ST_OK or ST_FILE_LOCK_CONFLICT */
void fsb_lock_detach  (lk)                                           /* the open ends: every lock of it is released */
```

**VMS lock manager mapping: multiple-granularity locking over a binary tree of ranges.** The lock manager only knows named resources, not ranges. The 64-bit offset space is a binary tree (the root covers all, each node splits in two). A byte range is stored as the usual minimal cover by tree nodes (at most about 2 x 64 nodes, normally one to three). A lock of a node takes the node's resource in **PR** (shared) or **EX** (exclusive), and the **ancestors in an intent mode**: **CR** for a shared lock, **CW** for an exclusive one. The standard compatibility matrix then gives exactly the conflict rule:

| held by another open | new shared (PR + CR above) | new exclusive (EX + CW above) |
|---|---|---|
| shared on this node or above or below | granted (PR/PR, PR/CR, CR/CR) | refused (EX/PR, EX/CR) |
| exclusive on this node or above or below | refused (PR/EX, PR/CW, CR/EX) | refused |
| nothing overlapping | granted | granted |

Any two overlapping ranges have nodes of their covers on one path to a common byte, so the tree finds every overlap and no false one. Within one open, the open keeps **one lock-manager lock per node** and converts it to the least upper mode its own ranges need (PR with CW is PW, which is the lock manager's mode for "shared plus intent to write"); the open's own table above decides the same-open rules, so the lock manager's per-lock matrix is never asked about the open against itself. An unlock converts or releases the nodes of the exact range again.

**Reads and writes of other opens.** MS-FSA makes locks mandatory. A check per I/O against up to 126 resources is too dear, so the check has a fast path: every open that holds at least one range also holds a **CR lock on one extra resource, `FILE:HELD`**, for as long as it holds one. An I/O first tries a non-queued **EX** lock on `FILE:HELD` (and releases it at once): it is granted only if no open holds any range, which is one `$ENQ` and one `$DEQ` per I/O. (An open that holds ranges itself makes its own probe fail and takes the slow path: correct, only slower.) Only if some range is held, the I/O probes the nodes of its own range with the rule of 6a.1 (a read in PR, a write in EX, skipping nodes already covered by the open's own table) and answers `STATUS_FILE_LOCK_CONFLICT` on `SS$_NOTQUEUED`. Reads and writes of a text file are checked in canonical (client) offsets, which is what the lock table holds.

**Waiting locks (the server never blocks).** The spec requires a lock without `FAIL_IMMEDIATELY` to wait, and the client is told so: the wait is **visible on the wire**. The connection process serves one request at a time (`recv` in `serve()`), so a waiting lock must not sit in the handler. Proposal: the request is answered with an **interim response** (`STATUS_PENDING`, the async flag and an AsyncId), the pending range is kept in the open, and while any lock is pending the loop waits with `select()` on the socket with a **250 ms timeout**; on a timeout it calls `fsb_lock_poll` (a non-queued retry of the nodes) for each pending lock and completes the ones that are granted. `CANCEL` (found by AsyncId or MessageId, today a silent no-op) removes the pending lock and completes it with `STATUS_CANCELLED`. A pending lock that is the last element of a compound is allowed; one in the middle of a compound is answered `STATUS_LOCK_NOT_GRANTED` immediately (stated deviation). Polling at 250 ms is the same order as illumos's retry and adds no wake-up mechanism; a blocking AST on the node resources can replace the poll later, without changing the interface.

**Status mapping.** Conflict with fail-immediately: `STATUS_LOCK_NOT_GRANTED`. Unlock without a matching lock of this open: `STATUS_RANGE_NOT_LOCKED`. Range wraps 2^64: `STATUS_INVALID_LOCK_RANGE`. A directory: `STATUS_INVALID_PARAMETER` (MS-FSA 2.1.5.8). **The Windows access rule:** the handle must have been opened with a data right, `FILE_READ_DATA` or `FILE_WRITE_DATA` (`LockFileEx` documents `GENERIC_READ` or `GENERIC_WRITE`); an open with neither (an attribute-only or alias open) is `STATUS_ACCESS_DENIED`. The documentation names the right but not the status; `ACCESS_DENIED` is the status 3.3.5.14 lists for it and is to be confirmed against a Windows server. `LockCount` 0, a body length that does not match, or an element array not fully present: `STATUS_INVALID_PARAMETER`. Lock manager resource exhaustion (`SS$_EXENQLM`, `SS$_INSFMEM`): `STATUS_INSUFFICIENT_RESOURCES`, after rolling the request back. Everything the spec calls "stop and keep earlier steps" (a bad element in the middle) keeps them and says so in the test.

**Limits and costs.** One lock of a typical small range: its node (1 to 3) plus up to 63 intent ancestors the first time an open locks in that part of the tree, shared afterwards. The service account needs a lock quota (`ENQLM`) of a few hundred at least. Measured on the VAX: a range of 13 bytes costs about 15 to 20 locks (about 64 for the first, the chain of ancestors up to the root, shared afterwards), so 60 ranges of one open need about 1000 and the `ENQLM` of 2000 the installer sets is the limit of one connection process; a process that runs out gets `STATUS_INSUFFICIENT_RESOURCES`.

### 6a.5 What it deliberately does not do

- No oplocks or leases; a client that sends a lease request still gets none, so every client sends its locks to the server (nothing is cached on the client).
- No lock-sequence (replay) handling, no durable handles.
- No lock seen by a local VMS program, except through the record locks of 6a.8.
- No block-granular lock profile: every lock is an ordinary byte range, so a client that locks 512-byte elements works unchanged.
- Unlocking with a different mode than the lock is not possible in SMB2 (the element carries only `UNLOCK`); the open's table finds the match by offset and length, as the spec's `LockToRemove` search does (exclusive first).

### 6a.6 Tests


### 6a.7 Design choices

1. **Lock-manager tree** for the VMS backend.
2. **Locks of the service's UIC group**, the lock manager's default scope, no privilege (first decided system-wide with `SYSLCK`, dropped: every connection process is in the service account's group and locks in its persona, so group scope already sees every connection; the privilege bought nothing and added a failure mode). The kit's installer raises the quota `ENQLM` of the account.
3. **Text files carry locks in canonical offsets.**
4. **Waiting locks do not block the process**: an interim `STATUS_PENDING` tells the client the lock is waiting; the process keeps serving (and the CANCEL arrives and is handled) while a `select()` timeout retries the pending ranges. Phase 1 has no AST machinery.
5. **Reads and writes are checked against the locks of other opens** (the Windows rule, mandatory), with the fast path of 6a.4: state exists only for files that are in the locking protocol, and a read or write of any other file costs one non-queued probe of the lock manager. If that probe proves too slow, a per-connection "no lock is held anywhere" hint (one resource, a blocking AST on the first lock) replaces it.
6. **Access rule: Windows semantics** (6a.4, status mapping).

### 6a.8 Record locks for local VMS programs

**The problem.** The locks of 6a.4 are lock manager resources with `smbd`'s own names. RMS never asks for them, so a local program could update a record an SMB client had locked, and the other way round. Measured on the VAX before this was built: a program held the RMS lock of record 1, an SMB client was granted an exclusive lock of the same bytes and wrote them, and the program's `$UPDATE` then silently replaced what the client wrote.

**The design: two layers.**

1. Between SMB clients nothing changes: the byte-exact tree of 6a.4.
2. For local programs, the backend also locks **every record the byte range touches**, through a second stream on the file: `FAC=GET`, all sharing allowed, **no `UPI`** (with it RMS locks no records), opened as the user of the request at the open's first LOCK. Each record is `$FIND` by RFA with **`RAB$M_REA | RAB$M_ULK`** ("lock for read, others may read", held until released). Shared and exclusive SMB locks use the same mode: `REA` locks are compatible with each other, so two connection processes whose ranges share a record do not collide here, while a program that asks for the normal (exclusive) record lock gets `RMS-E-RLK`.

The SMB request is not limited by record boundaries: the range is rounded **outward** to whole records, which only local programs notice.

**Which files.** Sequential organization, record format `FIX`: that includes the default for new binary files (fixed 512). The RFA is computed from the byte offset (`lockrange.c`, `lr_records` / `lr_rfa`): a record takes an even number of bytes, and with `BLK` no record crosses a block. Not covered, and served as before: variable, VFC and stream files (a record's position depends on the contents), relative files (positions are computable, not built or tested), indexed files.

**Rules.**

| Case | Result |
|---|---|
| A program holds the lock of a record the range touches | `STATUS_LOCK_NOT_GRANTED`; nothing of the request stays locked; a waiting lock waits and is granted when the program releases it |
| Several ranges of one open in one record | the record is locked once and released with the last of them (RMS keeps no count: one `$RELEASE` frees it) |
| Range past the end of file | no record there, so no record lock; the SMB lock stands. Records appended later are not locked |
| More records than the lock quota allows | `STATUS_INSUFFICIENT_RESOURCES`, nothing of the request stays locked: a range is refused, never half protected |
| The record stream cannot be opened | the SMB lock stands without record locks, and the log says so |
| Out of lock quota (`RMS$_ENQ`) | `STATUS_INSUFFICIENT_RESOURCES` |
| Close, disconnect, end of the process | the stream closes, and RMS releases its locks |

**The lock quota is the limit.** Each record lock is a lock of the connection process, so its quota is `ENQLM` of the **service account** (`TCPIP$SMB`, 2000 from the installer), not of the user a session maps to: assuming a persona does not change process quotas. Record locks leave 200 of it free (`REC_RESERVE`), because the tree locks, the check of every read and write against them and RMS itself need locks too. That is about 1,800 records for one connection, a little under 1 MB of a fixed-512 file: a whole-file lock of a larger one is refused. Raise `ENQLM` to raise the limit.

**Writes without a lock.** SMB does not make a client lock before it writes, but the server must enforce the locks of others: a write over another open's byte-range lock fails with `STATUS_FILE_LOCK_CONFLICT` ([MS-FSA 2.1.5.4](https://learn.microsoft.com/openspecs/windows_protocols/ms-fsa/fbf656c3-b897-4b9c-abfd-7c8d876d77a1), step 14). `smbd` treats a program's record lock the same way: before it changes an existing fixed-length file in place it locks (`REA`) the records the write touches, writes, and releases them, so a held record refuses the write and no program can take one while the write runs. A write longer than the quota allows is checked in turns instead of holding every record at once. A second record stream per writing open does this; the logical `SMBD_NO_WRITE_CHECK` (system or process) turns it off.

**Reads are not checked against record locks.** The specification would fail a read of an exclusively locked range ([2.1.5.3](https://learn.microsoft.com/openspecs/windows_protocols/ms-fsa/aa57e052-40d4-4d9f-837d-2b0ce7c87cf4), step 8); a deliberate departure, so that a file a program is updating can still be copied.

**What it does not do.**

- A program that reads without locking (`RRL`, `NLK`, or a file it opened without sharing writes) is not affected, and a program holding a `REA` lock does not block an SMB exclusive lock.
- Programs that use block I/O or `UPI` take no record locks and see none. Only file sharing separates them from SMB clients.

**Cost.** One more open of the file per locking SMB open and per writing open, one lock per record held, and one record lookup per record a write changes.

**Measured** (in-place writes over SMB from the Mac to a 1 MB fixed-512 file, time per write, median of three runs, check off and on by `SMBD_NO_WRITE_CHECK`):

| Write | Off | On |
|---|---|---|
| 512 bytes (1 record) | 19.5 ms | 18.8 ms |
| 4 KB (8 records) | 28 ms | 32 ms |
| 64 KB (128 records) | 296 ms | 321 ms |

The runs of one setting spread by as much as the differences (64 KB: 280 to 349 ms), so the cost is somewhere below about 15 %. **The check is on by default.**


**Next (not started):** a spike on `SMBACP` as a gateway from lock manager / RMS locks taken on a mounted share to SMB locks at the server. RMS takes record locks itself and the ACP sees no request for them, so whether this can be done at all is the question of the spike.

## 6b. Share modes

Two opens of one file must agree: what one does (read, write, delete), the other must share. Otherwise the second is refused with
`STATUS_SHARING_VIOLATION`, before anything is created, truncated or opened. The rule is
[MS-FSA 2.1.5.1.2.2](https://learn.microsoft.com/openspecs/windows_protocols/ms-fsa/8c0e3f4f-0729-49f4-a14d-7f7add593819); overwriting an existing
file counts as writing it and superseding as deleting it
([2.1.5.1.2](https://learn.microsoft.com/openspecs/windows_protocols/ms-fsa/41f3734a-5bba-4c3b-9d04-7baafc9b7bfe)). An open that only touches
attributes takes no part. Before this, `smbd` ignored `ShareAccess`.

**Between connections** (each is its own process): the lock manager, three resources per file (read, write, delete). An open that does the thing
takes `CW`, one that denies it `PR`, one that does both `PW`; those modes are compatible exactly when the SMB rule allows the two opens. A file is
named by the **file ID of its directory and its name** (upper case, no version), so the modes hold across versions, for a file not yet on disk, and
through overlapping shares. A rename takes them to the new name; renaming onto a file that is open is `STATUS_ACCESS_DENIED`.

**Local VMS programs:** an open that denies writers is read through an RMS open without `SHRPUT`/`SHRUPD`, so a program cannot open the file for
writing (`RMS$_FLK`); once that client writes, the writing handle keeps the restriction. A program that already has the file open for writing makes
the SMB open fail with the sharing violation. A program that opens with no sharing of its own is refused by any SMB open, as before.

**Limits.** Local programs are not kept out of a text file while a client appends to it, nor of the old version while a client writes a replacement
(a new version). A client of a read-only share cannot stop others reading. Renaming a directory does not look for open files below it. A version
named explicitly shares the modes of the plain name. Not checked: another client setting times or the EA by an attribute-only open while the file is
held with writing denied.

`SMBD_NO_SHARE_CHECK` (a logical) turns the SMB check off. The same change fixes lock names: the volume part is now the device itself, so shares
registered as `dua0:`, `DUA0:` or through a logical name share byte-range locks (before, they did not see each other's).

Open and close cost 62 ms with and without the check.

## 7. Operating

- **After a reboot.** The kit's startup block in `SYS$MANAGER:SYSTARTUP_VMS.COM` defines the system logicals `SMBD$SHARES`
  and `SMBD$USERS` (used by `SMBCTL`), registers the online help and loads the client file system; the TCP/IP Services service
  `SMBD` is defined and enabled by the installer and its run procedure defines its own process logicals. A VMS upgrade replaces
  the system command table: `@SYS$SYSDEVICE:[TCPIP$SMB]SMBCTL_DCLTABLES SYS$SYSDEVICE:[TCPIP$SMB]SMBCTL.CLD` puts the verb back.
  Check afterwards: `SHOW LOGICAL SMBD_*`, `TCPIP SHOW SERVICE SMBD /FULL`, `SMBCTL SHOW USER`.
- **Logs**: `[TCPIP$SMB.LOG]SMBD.LOG` and `.ERR`: each connection process makes its own new version of each, so concurrent
  connections never collide. `smbd` opens them itself (the logical `SMBD_LOGDIR`, defined by `SMBD_AUX_RUN.COM`) **shared for
  reading** and flushes every line to disk, so a log can be `TYPE`d or `SEARCH`ed while its connection is still open. (A log
  that is `SYS$OUTPUT` of the process is locked while the process lives: `%SEARCH-W-OPENIN ... RMS-E-FLK`; without `SMBD_LOGDIR` the logs are that.) Add `SMBD_VERBOSE` (commented line in
  the run procedure) for a line per request with the live counts `[sessions n trees n opens n]`. `PURGE` the directory now and
  then, or `SET DIRECTORY/VERSION_LIMIT=20 SYS$SYSDEVICE:[TCPIP$SMB.LOG]`.
- **Dead connections**: `smbd` turns on TCP keepalive for each connection (probe after 60 s idle, every 15 s, 4 probes), so a client
  that vanishes without closing (power off, network cut) ends its process after about two minutes instead of holding one of the
  service's `Limit` slots. `TCPIP SHOW SERVICE SMBD /FULL` shows `Active` against `Limit`; at the limit new connections are
  closed before any data. To free a stuck slot by hand: `SHOW SYSTEM` (the processes are named `TCPIP$SM_BG<n>`), then `STOP/ID=<pid>`.
- **Update the image**: `COPY/LOG <build tree>[.SRC]SMBD.EXE SYS$SYSDEVICE:[TCPIP$SMB]SMBD.EXE`; every
  connection starts a fresh process, so nothing restarts.

- **Windows `net use` fails at once, and `SMBD.LOG` (with `SMBD_VERBOSE`) shows session setup, tree connect, one signed IOCTL
  (`cmd=11`) and then a LOGOFF (`cmd=2`), and again**: Windows signs its `FSCTL_VALIDATE_NEGOTIATE_INFO` IOCTL even when the
  session does not require signing, and ends the connection if the response is not signed too (MS-SMB2 3.2.5.14.12). The
  server signs the response to every signed request (3.3.4.1.1 item 3), and every response of a session that requires signing.
- **Windows `net use \\host\share /user:u *` fails with "System error 2148073478" (0x80090006, an invalid signature)**: Windows
  puts a second session (another logon) on the connection it already has to the server, and logs sessions off in the middle of
  connecting. The server allows up to 32 sessions per connection, 128 trees and 128 open files (Samba: 65534 sessions, 65534 trees
  per session, `max open files` = 16384 opens, `STATUS_INSUFFICIENT_RESOURCES` when full, no eviction). When a table is full it ends
  the least recently used session, because Windows keeps a session on its cached connection after `net use /delete`, and
  `System error 8` means a table was full. Each session has its own SessionId, signing key and VMS identity (a persona per
  session, switched for every request); the LOGOFF response is signed; `PreviousSessionId` ends the same user's old session
  (3.3.5.5.3). To see what a client does, set `SMBD_VERBOSE` (a commented line in `SMBD_AUX_RUN.COM`): `SMBD.LOG` then has a
  line per request.
- **Windows `net use S: \\host\share` says "network path not found" (error 53) although `net use \\host\ipc$` and `net view` work**:
  the DFS referral that Windows sends to `IPC$` before a disk share must be answered `STATUS_FS_DRIVER_REQUIRED` ("not DFS"), for
  `FSCTL_DFS_GET_REFERRALS` (0x00060194) as well as the `_EX` form (0x000601B0); the server does. `net use * \\host\ipc$` says error 66 ("resource type is
  not correct"): that is right for any server, a drive cannot be mapped to `IPC$`.
- **A share "works" for one VMS user and shows "access denied" / "not found" for another**: the logon worked (the log
  says `account X -> VMS user Y: ok`) and the mapped VMS user cannot open the share root. `SMBD.ERR` says
  `smbd: share NAME: cannot open the root: status ...`. Give that VMS user read access to the whole path of the
  share root (every directory down to it needs read/execute for them, `DIRECTORY/SECURITY`), or share a
  directory they can read. The server never falls back to the service account for a mapped user.
- **Troubleshooting order.** (1) A client connects and gets no data: the logs, `%DCL-E-NOCMDPROC` means
  `/LGICMD` or an unreadable `LOGIN.COM`. (2) `SHOW SECURITY` on the run procedure, its directory and the
  image. (3) Logon refused: `-v` logs `account X -> VMS user Y: refused` and the failing persona status
  (`SS$_NOIMPERSONATE` = the service account lacks the privilege). (4) Run `SMBD` by hand from a terminal on a
  high port to separate service problems from program problems.
- **Backups and security.** Back up the service home; keep `USERS.DAT` and `SEED.HEX` out of ordinary
  backups readable by others; replace any seed or password that was ever written down; keep `IMPERSONATE` the only extra
  privilege and the service account unable to log in. Signing is negotiated: a session is signed when the client
  asks (Windows 11 does). To refuse unsigned sessions altogether, set `-S required` or the logical `SMBD_SIGNING` = `required`
  (a line in `SMBD_AUX_RUN.COM`, commented out as shipped); unsigned sessions have no message integrity, logons are authenticated either way.

## 8. Architecture

**Target:** OpenVMS VAX 7.3 with TCP/IP Services. **Languages:** C (DEC C V6.4) and Macro-32 where C cannot do the job (DEC C on VAX has no
64-bit integer and no rotate). **Build:** MMS on the target, from `vms.build.json` (`docs/BUILDING.md`). `smbd` speaks SMB 2.0.2: it reads
and writes, serves Windows, macOS and Samba clients, and maps SMB accounts to VMS users. The wire and crypto code started from the
2.11BSD `smbd` of davepl/pdpsrc; its process model, file system, identity and entropy parts are VMS-specific.

### 8.1 Process and transport

One process per connection under TCP/IP Services. `TCPIP SET SERVICE SMBD /PORT=445 /PROTOCOL=TCP /USER_NAME=TCPIP$SMB /PROCESS_NAME=...
/FILE=SMBD_AUX_RUN.COM` makes the auxiliary server own the port and start a detached process per connection, so the service account needs no
port privilege and no connection table exists. The process takes its connected socket with `socket(TCPIP$C_AUXS, SOCK_STREAM, 0)`, then uses
`getpeername`, `recv` and `send` (standard I/O cannot be used on sockets). RMS provides the sharing between connections. `/LGICMD=NL:` on the
service account and a free `/LIMIT` slot are needed (section 7).

- A frame is read by the length in the 4-byte NetBIOS header, looping until complete; a short read is not a close. A connection that ends before
  its first frame is a probe (macOS Finder opens, closes, and reconnects 0.15 s later) and is not an error.
- Every connection sets `SO_KEEPALIVE` (60 s idle, 15 s interval, 4 probes) and `TCP_NODELAY`.
- For bring-up, `smbd -p port` is a standalone listener serving one connection at a time (default port 1445; port 445 needs `SYSPRV`, `BYPASS`,
  `OPER` or a system UIC). The installed service refuses the standalone and test options.

### 8.2 Modules

```
src/lib/       wire.c (get/put, UTF-16 <-> ASCII)  names.c (SMB path <-> VMS spec)  rng.c (entropy)  fsb_vms.c (the RMS/ACP backend)
               vmsdot.c (leading-dot names)  odsea.c (the DEC-ODS-1 EA)  client/ (the SMB2 client engine, docs/smb-acp.md)
src/crypto/    md4 md5 sha256 hmac aes128 cmac rc4 and the SMB 3 signing key, one module each (crypto.h)
src/smbd/      smb2.c (header, dispatch, compounds, credits, commands)  auth.c (SPNEGO, NTLMv2, signing)  rpc.c (srvsvc)
               view.c, wview.c (the read and write views of files)  tsize.c (text size cache)  smbd.c (transport, options)
src/ctl/       SMBCTL, the mount code      src/acp, src/driver   the client file system (docs/smb-acp.md)
```

The protocol core never touches a file or a socket directly: it calls the `fsb_*` backend (`fsb.h`) and the transport. A host (Unix) backend
exists for the test suites.

### 8.3 Names

A share root such as `DUA0:[SHARE]` and an SMB path `dir\sub\file.txt` give `DUA0:[SHARE.DIR.SUB]FILE.TXT`. The server builds the spec
from a validated path and never passes a client string to RMS.

- **Valid names:** `name.type`, each up to 39 characters from `A-Z a-z 0-9 $ - _`; matching ignores case and names are shown in lower case. One
  dot separates name and type; `makefile.` is `makefile` with an empty type. A name that cannot exist on the volume gives
  `STATUS_OBJECT_NAME_INVALID` on create and `STATUS_OBJECT_NAME_NOT_FOUND` on open, and never reaches RMS. The one mapping is the leading dot
  (section 6).
- **Containment:** the components `.` and `..`, device names, `[ ] :` and a `;` that is not a version are rejected, as are absolute paths and
  drive letters, so a path cannot leave the share root. `*` and `%` would make RMS treat an open as a wildcard, so they are refused too.
- **Directories:** `X` is the file `X.DIR;1` in its parent. A listing shows `X` as a directory and hides the `.DIR;1` file; `.` and `..` come first
  in listings of non-root directories and never at the root. A directory is created with `LIB$CREATE_DIR` and removed by erasing `X.DIR;1` once it
  is empty.
- **Wildcards:** DOS wildcards (`* ? < > "`), case-insensitive, matched by the server on the directory scan (`*.*;*`); `*.*` matches names with no type.
- **File id:** the RMS FID (file number, sequence, volume) is the SMB `FileId`; a reused number returns with a new sequence.
- **Versions:** section 9.4.

### 8.4 Configuration

System logicals: `SMBD$SHARES` and `SMBD$USERS` (section 1). The process logicals the run procedure defines are listed there too. A share is a
name and a root directory; `IPC$` is built in. Options: `-p` port, `-s` share, `-w` writable, `-S` signing mode, `-C` credit limit, `-v`, `-V`
(qualified version names), `-I file` (install the entropy seed).

## 9. File behaviour, as built

### 9.1 RMS as the file layer

The backend (`src/lib/fsb_vms.c`) uses RMS block I/O and the C run-time library, and the ACP through `$QIO` for file attributes.

| Need | How it is done |
|---|---|
| Read any byte range | `$READ` with `FAB$M_BIO|GET`, `rab$l_bkt` = first VBN, at most 65,535 bytes a call. The server **clamps every read to the logical end of file** itself; it does not trust RMS to stop there. |
| Size | `(EBK-1)*512 + FFB` from `XABFHC` (the allocation if the file has no end-of-file mark) |
| Write | block `$WRITE` at VBN, with a read-modify-write of the first and last block for byte offsets; a sequential file extends by itself |
| Open by name, scan | `$PARSE` once, `$SEARCH` per entry (`RMS$_NMF` ends it), `RMS$_DNF` against `RMS$_FNF` tells "path not found" from "file not found" |
| Attributes of an entry | the C RTL `stat()` (needs no read access to the file; size, creation and revision times, FID, format, mode). `$OPEN` by FID with `XABFHC`, `XABDAT`, `XABRDT` and `XABPRO` chained, for what `stat` lacks (100 ns times, protection). Only the entries a reply returns are looked at, and `FileNamesInformation` needs none. |
| Delete | `$ERASE` of a closed file (an open elsewhere gives `RMS$_FLK`, mapped to `STATUS_SHARING_VIOLATION`); delete-on-close is remembered on the handle |
| Rename | `rename()` / `$RENAME`: both names parsed, new entry entered, old removed; one device only |
| Protection and owner | `XABPRO` (`pro`, `uic`); the file system checks access as the process identity (section 10), so the server has no mode-bit logic of its own except to show READONLY |
| Times | section 9.5 |
| Status | one table maps `RMS$_*` and `SS$_*` to `NTSTATUS`: not found, path not found, access denied, exists, disk full (`SS$_DEVICEFULL`), invalid name, sharing violation, end of file, no more files |

Reading attributes costs an open per entry; on this CPU a 200-entry listing is perceptible but acceptable.

**Sharing.** Each open maps SMB access to `FAB$B_FAC` and `ShareAccess` to `FAB$B_SHR`; RMS compares each open with all others across all
processes.

| SMB `DesiredAccess` | `fab$b_fac` | SMB `ShareAccess` | `fab$b_shr` |
|---|---|---|---|
| read data, execute | `BIO\|GET` | FILE_SHARE_READ | `SHRGET` |
| write data, append | `BIO\|PUT` (+`GET` if read too) | FILE_SHARE_WRITE | `SHRPUT\|SHRUPD\|UPI` |
| delete | `$ERASE` / delete-on-close | FILE_SHARE_DELETE | not expressible; section 6b |

`UPI` is required for write-shared block access. With it RMS does no locking and the header's end-of-file fields are those of the last `$CLOSE` or
`$FLUSH`, so another connection can see a stale size while a writer is active; an extending write is therefore made visible by closing and
reopening the writer.

### 9.2 Text and binary files

A normal VMS text file (and anything FTP stored in ASCII mode) is **RFM=VAR, RAT=CR**: block 1 holds 2-byte length words, not text, and its raw
size is larger than its text size. Object files are VAR with no carriage control, executables FIX/512. The rules:

1. **Metadata beats inference.** The file's RMS attributes (or a client-supplied extended attribute) say what it is.
2. **Content beats filename.** Nothing is inferred from `.TXT` or `.EXE`.
3. **Ambiguity preserves bytes.** When unsure the file is stored and served raw (FIX/512): a wrong "binary" is harmless, a wrong "text" corrupts
   silently.
4. **Classify before writing.** The format is decided from the first data, then the file is created in that format. Nothing is written in one
   representation and relabelled.
5. **Native state is authoritative afterwards.** The file's RMS header decides how it is served; the server keeps no classification.
6. **File data is not examined on read**, except the size scan of 9.3.

**Reading: the byte stream a client sees**

| RMS format | Stream | Size on open, in listings |
|---|---|---|
| **VAR + RAT=CR** (ordinary text) | canonical text: each record followed by CR LF | canonical size (9.3) |
| FIX, UDF, VAR with RAT=0, STM, STMLF, STMCR, anything else | raw blocks, byte for byte, any offset | raw end of file `(EBK-1)*512 + FFB` |
| VAR+FTN/PRN, VFC | raw | raw |
| relative, indexed | raw blocks (not meaningful to most clients) | raw |
| directories | directory | |

Records are `[len:2 LE][data][pad byte if len is odd]`, continuous across blocks (records may span blocks unless RAT=BLK; with BLK a `0xFFFF`
length word ends the usable part of a block). The reader parses the raw blocks on the block-I/O path. A stream file is served raw because it
already is a byte stream (STMLF ends lines with LF). Records that contain CR or LF bytes do not round-trip exactly.

**Writing.** A new file is *staged* (9.6), so it is created in its final format after the decision. With no client attribute:

- The sample is the first 4096 bytes at offset 0 if the first write has them, otherwise the first 512, decided when 512 bytes have arrived or at
  CLOSE. Short writes are held in a bounded buffer.
- **Binary** (tested first): any NUL, or a byte in 0..6, 14..25, 28..31, 127. ^Z (26) is text only as the last byte of the whole file. ESC and 7..13 are
  text. Bytes >= 128 are text only if the whole sample is valid UTF-8 (a BOM is fine); UTF-16 shows NULs and so is binary.
- **Text** becomes `VAR`+CR: the terminators CR LF, CR, LF CR and LF are stripped and each line is a record. An over-long line is an error, never
  cut. A final ^Z is accepted and stored as a short last line.
- **Binary, ambiguous or empty** becomes FIX/512, raw blocks, with a byte-exact end of file.
- A first write that is not at offset 0 makes the file binary. The decision is immutable for that file version.
- An existing non-record file is edited in place (random writes, appends, extension; a gap is zero-filled so old disk contents never show; a shrink
  to a non-zero size is refused, truncation to zero works). An existing record file is replaced as a whole, not patched.
- Extended attributes are not used to choose the format; the server offers one EA, `DEC-ODS-1` (RFM, RAT, MRS, protection, user attribute
  bytes, version, with an appended `ODS2` section), built from the file header on each query so a client can rebuild a file exactly. The
  byte-stream rules above do not depend on it.

Text is stored as VAR+CR, not STMLF, so the policy is the same on every Files-11 system; STMLF would give an exact size and any offset but keeps a
stray CR in each line of CR LF input.

### 9.3 Sizes in listings

Every reply that carries a size (every directory information class, CREATE, QUERY_INFO, and the CLOSE of a file that was written) reports the size
of the text a client will read, so `stat == read` always, and `write == stat` as far as the canonical form allows. Editors and sync tools compare
size and time between a listing and an open, and a listing that says 10,130 while the open says 10,000 makes a file "changed on disk" at every
refresh. Code: `src/smbd/tsize.c`, `view_listing_size` in `view.c`.

- **What it is.** Canonical = the sum of each record's data + 2 = raw - (number of odd-length records): never more than the raw end of file and up to
  about 1 % less (random text lines 0.96 to 1.01 %; all-even lines 0). Neither Files-11 nor RMS keeps a record count for a variable-length file, so
  the size comes from one pass over the record count words (about 0.21 ms per KB on the VAX). The size is exact or the raw upper bound, never an
  estimate: a size too large is harmless to a reader, one too small loses the tail.
- **The cache** is per `smbd` process, keyed by volume, file ID, revision time and raw end of file; any change by RMS, the ACP or this server changes
  one of them. It is filled when the server closes a text file it wrote (the size is known, no pass), and by the scan on open or in a listing (a hit
  skips the open-time scan).
- **Budget.** One listing request scans at most about 2 MB of text and no file over 4 MB (`SMBD_TSIZE_BUDGET`, `SMBD_TSIZE_FILEMAX`); what it
  leaves keeps the raw end of file, still a safe upper bound, until a later listing or the file's open makes it exact.
- **Racy rule.** An entry made while its file's revision time was within 2 s of the newest revision time the process has seen on any file is not
  believed until recomputed, because the revision time has one-second resolution. The process's own `time()` cannot serve as "now": on the VAX
  `time()` and `stat()` differ by an hour.
- `AllocationSize` is the size rounded up to 512. A set of times by a client changes the cache key, which is why the time is stored before the
  cache is filled.
- Clients: macOS (AAPL) says nothing about data-fork sizes, so `EndOfFile` and `AllocationSize` keep the MS-FSCC meaning; Linux `cifs.ko` takes
  `i_size` from the listing entry and revalidates after an open, so a listing that disagrees with the open makes its size flip; Samba has the same
  rule. This matches the specifications (MS-FSA 2.1.5.6.3: `Entry.EndOfFile = Link.FileSize`; 2.1.4.19: a directory entry's `EndOfFile` is a copy
  that the object store refreshes when the stream changes).
- **Limits.** A lone LF or CR becomes CR LF on a rewrite, so such a write is one byte per line smaller than the read; a last line without a
  terminator gains one on the first read. There is no persistent size (INFO ACE, header bytes or index file): each connection scans a file once.
  There is no per-connection LF view for clients that negotiate the Apple extension.

### 9.4 Versions

Files-11 versions are real on VMS. By default the server follows plain SMB naming: a name without `;` is the **newest version**, listings show
one file per name, and every operation acts on the file as a whole. What the open's disposition does to the versions is always on:

| Open of | Result |
|---|---|
| a new name (`FILE_CREATE`, `OPEN_IF`, `OVERWRITE_IF`) | version 1 |
| `FILE_CREATE`, name exists | `STATUS_OBJECT_NAME_COLLISION` |
| `FILE_SUPERSEDE`, name exists | the **next version** (highest + 1); the older ones stay |
| `FILE_OVERWRITE`, `FILE_OVERWRITE_IF`, name exists | the **same version number is replaced**; no new version |
| `FILE_OPEN` / `OPEN_IF` and write (non-record file) | edited in place: the same version |

Nothing a write does deletes an older version. **Delete** of a plain name removes every version; **rename** moves every version with the numbers
kept (onto an existing name it is a collision unless the client asks to replace, and then each version lands as the next version of the
destination). Hidden names `SMBD$*.TMP` (a stage) and `SMBD$*.BAK` (a backup) are not listed, not matched and not creatable.

**Replacing a version never deletes it first.** `rename()` onto an explicit version that exists fails, so `replace_version` renames the old
version aside to `SMBD$<pid>_<n>.BAK`, renames the stage to `NAME.TYP;n`, and only then deletes the backup. If the second rename fails the old
version is renamed back and nothing has changed (the client gets the error on CLOSE); a crash in between leaves the backup, never a lost version.
`SET DIRECTORY/VERSION_LIMIT=n` on a share directory trims old versions when a file is published under a plain name; a replace keeps its number
and does not trigger it.

**The qualified layer** (`smbd -V`, logical `SMBD_VERSION_NAMES`; **off by default**, for tests) lets a client address one version by name.
`;` followed by nothing, `0`, `-1`, `*` or a decimal 1..32767 with no leading zero is a version suffix (`names.c`, `version_split`); anything else
(`;beta`, `;70000`, `;01`, `a;1;2`) is an ordinary, invalid name. With it off, `;` names are rejected with `STATUS_OBJECT_NAME_INVALID` and a
`;` pattern matches nothing.

| Operation (layer on) | Meaning |
|---|---|
| `FILE_CREATE` of `NAME;n` | exactly version n (collision if it exists); a missing n is also made by `OPEN_IF`, `OVERWRITE_IF`, `SUPERSEDE` |
| `FILE_CREATE` of `NAME;` or `NAME;0` | highest + 1, never a collision |
| `OVERWRITE(_IF)` / `SUPERSEDE` of `NAME;n`, `;0`, `;-1` | replaces that version (its number stays), the newest, the oldest |
| `NAME;-1` to create | `STATUS_OBJECT_NAME_INVALID` |
| delete of `NAME;n` | that version |
| rename of a qualified source | that version: to a plain, `;` or `;0` destination highest + 1, to `NAME;n` exactly n; a plain source to a qualified destination is refused |
| listing pattern with `;` | every version whose `name;n` matches, named `name;n`; `*;0` the newest of each, `*;-1` the oldest, named with the real number |
| information of a qualified name | that version's size, times and file ID |

Directories have no versions. Limits: no `;*` name in a CREATE (NTFS name rules refuse `*`), the CLOSE response does not return the new version
number, there is no capability announcement, and hard links (`FileLinkInformation`) are not implemented.

### 9.5 Times

Files-11 keeps a creation date and a revision date (and an expiration and a backup date that SMB has no field for). The server stores both a client
sets.

| SMB | Files-11 | Read | Set |
|---|---|---|---|
| CreationTime | creation date (`ATR$C_CREDATE`) | yes | **stored** |
| LastWriteTime | revision date (`ATR$C_REVDATE`) | yes | **stored** |
| ChangeTime, LastAccessTime | none | the revision date | accepted, kept in the open only |
| expiration, backup date | not mapped | | untouched |

- A set of `0` keeps, `-1` freezes the write time at the value the file has when the -1 arrives, `-2` resumes; a value below -2 is
  `STATUS_INVALID_PARAMETER`. Attributes ARCHIVE, HIDDEN, SYSTEM and TEMPORARY are accepted and ignored (refusing them aborts Finder and git); a
  failure to store times never fails the close (logged).
- **A reported time is never FILETIME 0** (Windows `dir` prints "The parameter is incorrect"): a blank revision date takes the creation date, a
  blank creation date the revision date, both blank 1-JAN-1980.
- **Conversion.** FILETIME and the VMS quadword are both 100 ns counts (1-Jan-1601 and 17-Nov-1858; the offset is `0x01211C7789534000`), but Files-11
  dates are **local time** and the offset depends on the date, so the conversion uses the zone rules (`SYS$LOCALTIME`, through the C RTL's
  `stat()`/`localtime()`/`mktime()`) and never the logical `SYS$TIMEZONE_DIFFERENTIAL`, which can be stale. DEC C has no 64-bit integer: FILETIME
  arithmetic is done in 32-bit limbs (`filetime()` in `wire.c`, `ft_unix` for the other direction; 1970-2038, outside it a set is accepted and
  ignored). Whole seconds are kept.
- **Applied after the final close**, because the close stamps the revision date: `cmd_close` calls `fsb_set_times(path, ct, wt)` after the publish
  and the EA, then fills the size cache. The ACP stamps the revision date at `IO$_DEACCESS` of a channel accessed for write, so `fsb_set_times`
  passes the dates in the attribute list of the `IO$_DEACCESS` itself ("final attributes", which win) as well as in the `IO$_MODIFY`. A change of the
  creation date alone rewrites the file's current revision date so the deaccess does not move it. A directory is stamped through its file
  `PARENT]NAME.DIR;1`, at once by name.
- **What clients do.** macOS `cp -p`, `cp -a` and Finder create the file (staged), write, then open the *same name again for attributes only*
  while the first handle is open and set times, mode, flags and ACL on that handle. Windows Explorer and `robocopy` set the times on the data
  handle before the CLOSE. rsync, make and editors compare size and time. The server therefore:
  - gives an open for **attributes only** (no read, write or append access) of a name that is not on the disk, or is being replaced by this
    connection, an **alias** of the staged open of the same connection, tree and path: `SET_INFO` basic goes to that open, every other set class is
    accepted and ignored (`fchown`, `fchmod`, `chflags`, ACL), `QUERY_INFO` answers with that open's information, CLOSE frees only the alias;
  - forwards `SET_INFO` basic on an attribute-stream sink to the open of its base file, which is how `cp -p` over an existing file carries the time;
  - applies the times of an attribute-only handle on an existing file at the close of that handle.
- **Conformance.** MS-FSA 2.1.5.15.2 requires the object store to set the creation and write times a client sets; MS-FSCC 2.4.7 defines 0, -1, -2
  (the creation time is never changed by I/O; -2 is not supported by FAT, exFAT or CDFS either). Documented deviations with no effect on copy or
  sync tools: ChangeTime and LastAccessTime read back as the revision date, so after `cp -p` the ChangeTime equals the preserved write time.
- **Effect for an administrator.** A copied file keeps its old creation and revision dates, so selection by date (`BACKUP/SINCE=date` with
  `/CREATED` or `/MODIFIED`, `DIRECTORY/SINCE`, `PURGE` or `DELETE` with `/BEFORE`) treats it as old; `BACKUP/SINCE=BACKUP` is unaffected. This is
  what an NTFS-to-NTFS copy does too.

### 9.6 The write path

New files are **staged**: written under a hidden temporary name `SMBD$<pid>_<n>.TMP` in the target directory and **published by `rename()` on
CLOSE**; the disposition decides what that does to versions (9.4). A failed write poisons the stage and a dropped connection discards it, so a
half-written file never appears. Text becomes `VAR`+CR records (`$PUT`), anything else `FIX/512` through block `$WRITE`. Rename of a stage that
is still open changes the name it will be published as (`fsw_retarget`; macOS closes late and rsync renames its `.name.RANDOM` while it is open).
Mkdir gives the owner the Delete right so the directory can be renamed and removed. All of it sits behind `fsw_*` and `fsb_mkdir/delete/rename` in
`fsb.h`.

## 10. Identity: acting as the VMS user

Without it every client would act as the service account (`TCPIP$SMB`): any user could read what the account can read, files would belong to the
account, and VMS protection would protect nothing. With it, each access is checked against the mapped user's own rights and a file a client
creates belongs to that user.

**The mechanism.** `$PERSONA_CREATE`, `$PERSONA_ASSUME` and `$PERSONA_DELETE` (VMS 7.2 and later). `$PERSONA_CREATE(usrnam)` builds a persona (UIC,
rights, privileges from the authorization file); no password is involved and the caller needs **`IMPERSONATE`**. `$PERSONA_ASSUME` makes the
process act as it; `smbd` assumes `IMP$M_ASSUME_SECURITY | IMP$M_ASSUME_DEFPRIV` (UIC and rights, and the user's *default* privileges only).
Creating a persona reads the authorization file and needs `SYSPRV` as well: the service account has `SYSPRV` **authorized but not default**, and
`smbd` enables it with `$SETPRV` only around the two `$PERSONA_CREATE` calls of a logon (`sysprv_on`/`sysprv_off`), so a connection mapped to `-`
never runs with it. `$SETPRV` of a privilege that is not authorized answers `SS$_NOTALLPRIV` (0x681), a success-severity status: test it by value.

**The design.**

1. **The mapping file is the only source of identities.** `SMBD$USERS` has one line `ntname ntowf vmsuser` (section 2). The VMS user is written
   down, never derived from what the client sent. `-` means "do not impersonate" (act as the service account, for accounts that need only what
   the service account may see). A name that is not in the file cannot log on, and the installed service refuses to start without the file.
   There is no guest, default or wildcard user.
2. **Authentication uses the file's NTOWF** for that account; the service account's password plays no part.
3. **After the NTLM proof and before the logon reply, `fsb_login(vmsuser)`** creates the user's persona. Anything that goes wrong (no
   `IMPERSONATE`, an unknown VMS user, a failed create) fails the logon with `STATUS_LOGON_FAILURE`; it is never served as the service account.
   The reason goes to the log.
4. **Sessions.** A connection carries up to 32 sessions (128 trees, 128 open files). Each session has its own persona and signing key:
   `fsb_enter(handle)` assumes it before every request of that session, and the service account's persona (the "home") is assumed for
   everything else (authentication, session setup, `$PERSONA_CREATE`). `fsb_release` deletes a session's persona at LOGOFF and `fsb_logout`
   ends all of them with the connection. If `$PERSONA_ASSUME` fails the request is refused with `STATUS_ACCESS_DENIED`. When a table is full the
   server ends the least recently used session (Windows keeps a session on its cached connection after `net use /delete`).
5. Everything the server does for the connection (RMS reads and writes, the stage and publish, mkdir, delete, scans) is checked by VMS against the
   user. The server adds its own limit on top: a share is read-only unless marked `=rw`.
6. **Start-up order:** the configuration files, the entropy seed, the logs and the share roots are opened *before* the logon, as the service account.
   After the persona is assumed the process needs only the share roots.

**For the administrator.** `TCPIP$SMB` holds `IMPERSONATE` (authorized and default; the most powerful privilege it has, so the account has no
interactive, batch or remote access, and the image and the users file are protected; the kit's installer does this). Each mapped VMS user must be
able to use the share roots (protection, ACLs, identifiers); a user without access gets `ACCESS_DENIED` from VMS, as at a terminal. Map only
accounts whose **default** privileges are `TMPMBX,NETMBX`: a powerful default privilege would go to the SMB client. `$PERSONA_CREATE` does **not**
check a disabled (`DISUSER`), expired or out-of-hours account, and the service cannot read SYSUAF to check; `SMBCTL ADD USER` checks existence and
`DISUSER` when run with `SYSPRV`, `SHOW USER /FULL` reports them, and removing the line from the mapping file is what stops a user. A change applies
at the next logon. `SMBCTL` keeps one version of each configuration file because an older `USERS.DAT` still holds the old hashes.

**Limits.** No per-user quotas or accounting (`IMP$M_ASSUME_ACCOUNT`, `JOB_WIDE`); no login restrictions; no ACL identifier marks files made over
SMB, so a mapped user is indistinguishable from that user at a terminal. A version limit per share directory is the administrator's
(`SET DIRECTORY/VERSION_LIMIT=n`).

## 11. Authentication, signing and randomness

- **NTLMv2 inside SPNEGO**, then **HMAC-SHA256 SMB2 signing by negotiation**: the server advertises "signing enabled" and signs a session when the
  client asks (Windows 11 does). A response is signed when the session requires signing or the client signed the request; Windows signs
  `FSCTL_VALIDATE_NEGOTIATE_INFO` always, and that IOCTL **must** be answered and the answer signed or the client drops the connection (MS-SMB2
  3.3.4.1.1). `-S required` (logical `SMBD_SIGNING=required`) refuses every unsigned session with `STATUS_ACCESS_DENIED`. Windows clients that follow
  the November 2026 hardening (KB5135557) offer NTLM signing and `KEY_EXCH`; the server does not offer `KEY_EXCH`, so the session key is the NTLMv2
  `SessionBaseKey` and no RC4 is needed. There is no guest access.
- **Credentials.** VMS SYSUAF stores Purdy-polynomial hashes, which cannot give an NT hash, so the server keeps its own credential file
  (`USERS.DAT`, the NT hash, protected). SMB passwords are separate from VMS passwords.
- **Randomness.** There is no `/dev/urandom`. The seed file (`SEED.HEX`, installed from a system that has one: "The entropy seed", section 4) is mixed
  through SHA-256 with a bounded `SYS$GETJPIW` scan and `SYS$GETTIM`, and drives an **HMAC-SHA256 DRBG** that rekeys after each request. The VMS values
  are supplemental only; the seed provides the unpredictability. **The seed is used up:** after seeding the generator the server draws 64 bytes
  from it and overwrites `SEED.HEX` in place (one block of a fixed 129-byte Stream_LF file, so no new version and no copy of the old text). SMB
  needs little randomness: the 8-byte challenge, the server GUID, session and tree ids.
- **Signing cost on this CPU (VAX 8650).** MD4 about 540 KB/s, MD5 510, SHA-256 240, **HMAC-SHA256 290 KB/s**: about 220 ms of CPU to sign one
  64 KB message, so signed transfers are capped near 250 to 300 KB/s. NTLMv2's per-logon work is negligible. The default (signing only when the
  client asks) is the main lever; Windows requires signing by default and then gets it.

## 12. The SMB2 surface

```
NEGOTIATE (SMB2 and the SMB1 multi-protocol request)   SESSION_SETUP   LOGOFF   TREE_CONNECT (disk and IPC$)   TREE_DISCONNECT
CREATE   CLOSE   QUERY_DIRECTORY   QUERY_INFO   SET_INFO   READ   WRITE   FLUSH   LOCK   ECHO   IOCTL: FSCTL_VALIDATE_NEGOTIATE_INFO
the srvsvc pipe on IPC$ (NetrShareEnum, NetrShareGetInfo)
```

Answered `STATUS_NOT_SUPPORTED`: `CHANGE_NOTIFY`, `OPLOCK_BREAK`, other IOCTLs, SMB3 dialects, encryption, DFS, durable handles. Non-goals:
oplocks, leases, change notification, security descriptors, SMB1.

- Windows opens with an **SMB1 NEGOTIATE** listing `SMB 2.002` and `SMB 2.???`; the server answers with an SMB2 NEGOTIATE response (dialect `0x0202`,
  or `0x02FF` when `2.???` is offered). SMB1-only clients are dropped.
- MaxTransactSize, MaxReadSize and MaxWriteSize are advertised as 65536 or the client disconnects; real buffers are used.
- The client tree-connects `IPC$` before the real share; a CREATE on `IPC$` finds no pipe but `srvsvc`. The DFS referral Windows sends to `IPC$`
  before a disk share is answered `STATUS_FS_DRIVER_REQUIRED` (`FSCTL_DFS_GET_REFERRALS` 0x00060194 and the `_EX` form 0x000601B0).
- Related compound chains (what Macs send, with the all-ones FileId) and unrelated compounds (Explorer) are handled.
- **macOS (AAPL):** the `AAPL` create context is answered (server caps 1|4|16 = bulk attributes, Unix modes, v2 no-xattr; volume caps 0; the
  model string `SMBD_MODEL`, default `VMS`, picks the icon: `tools/macicon/`), with `MxAc` and `QFid`. Once negotiated, class-37 directory
  entries carry the maximal access in `EaSize`, the no-xattr flag and the Unix mode (`0444/0555` read-only, `0644/0755` writable), which is what
  stops Finder probing `._name` files. `FILE_NAMED_STREAMS` is reported but the stream namespace is empty (`file:stream` opens answer not found,
  creates are denied, `file::$DATA` is the file). A literal-name directory query is one lookup (`NO_SUCH_FILE`, then `NO_MORE_FILES`); credits are
  capped at 16 (8 stalls macOS, 32 queues too much); setting the creation time is accepted (Finder aborts a copy otherwise); a related CLOSE
  after a no-match query releases the handle.

