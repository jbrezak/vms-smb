# Security

**This port contains agentic created code and has not been independently reviewed. Review it before you rely on it. Use at your own risk.**

## Upstream

The server's starting point is [davepl/pdpsrc](https://github.com/davepl/pdpsrc) `bsd/smbd` (2.11BSD): SMB 2.0.2, NTLMv2/SPNEGO,
signing, compounds and share enumeration, in K&R C. Its wire and crypto code is the origin of `src/lib/wire.c` and `src/crypto/`. Report
a fault that also exists in upstream to upstream.

## What this port adds, and what needs review

All of the following is new code for OpenVMS VAX V7.3, outside upstream's review:

- **Logon:** NTLMv2 (raw or in SPNEGO) against an account file that holds **NT hashes**, never passwords (`SMBCTL` takes a password at a prompt
  and stores only the hash). **The account file (`USERS.DAT`) and the share registry (`SHARES.DAT`) are sensitive:** an NT hash is enough to log on
  to this server and can be attacked offline to recover the password. Only the administrator and the `smbd` service identity may read them (no group
  or world access); keep copies, old versions and backups out of anyone else's reach (`docs/smbd.md`, section 1). Signing is negotiated, and required with `SMBD_SIGNING=required`. NTLMv2 and HMAC-MD5 are weak by modern
  standards; use the server on a network you trust.
- **Acting as a VMS user:** a mapping file names the VMS user for each SMB account, and `smbd` serves files as that user
  (`$PERSONA_CREATE`, `$PERSONA_ASSUME`), so VMS file protection applies. The service account needs `IMPERSONATE`, and `SYSPRV` is authorized
  and switched on only around the persona call. A fault here is a privilege boundary fault. Read [docs/smbd.md section 10](docs/smbd.md).
- **Kernel code:** the client side is a pseudo-device driver (`SMBDRIVER`, MACRO-32) and an ACP (`SMBACP`) with a kernel-mode shim of four
  `$CMKRNL` entries and the mount routine in `SMBCTL` (`SMB_MOUNT`, also through `$CMKRNL`). A mistake there can crash the system. The
  kernel side moves I/O requests and completion status only; no protocol or file logic runs in kernel mode
  ([docs/smb-acp.md](docs/smb-acp.md), section 9).
- **Cryptography for a 32-bit machine:** MD4, MD5, HMAC, SHA-256, RC4, AES-128, AES-CMAC and the SMB 3 key derivation in C
  (`src/crypto/`). They pass known-answer tests; that is not an audit, and side channels were not studied. Signing in
  software is slow on this CPU.
- **Randomness:** VMS has no random device. Challenges, session ids and the server GUID come from an HMAC-SHA256 DRBG (SP 800-90A)
  seeded once per connection from a seed file named by `SMBD_ENTROPY_SOURCE`, mixed with a bounded process scan and the system time.
  The system values are supplemental, with no entropy credit. There is **no time-only fallback**: a missing or short seed file refuses the
  connection. **Nothing is shipped.** Given nothing, the installer makes a bootstrap seed from clock samples and says it is **weak**
  (on an emulated machine it is only as unpredictable as the host's scheduling). Generate the seed off the machine from a good source
  (`head -c 48 /dev/urandom | od -An -vtx1 | tr -d ' \n'`), move it over an encrypted or physically controlled channel, name it with
  `DEFINE/SYSTEM SMB$SEED_FILE` before `PRODUCT INSTALL` (or run `@SMB_SEED file`), and erase every copy elsewhere. The installer erases
  every version of the file you supplied. The server **uses the seed up**: on every connection it overwrites `SEED.HEX` in place with a
  seed drawn from its DRBG, so the seed you installed does not survive the first connection and no version of the file holds it.
  Keep `SEED.HEX` out of backups: a restored file is a seed that has been used. Docs: `docs/smbd.md`, "The entropy seed".
- **File semantics:** record-file text conversion, ODS-2 name mapping, share modes, byte-range locks through the lock manager, and the
  `DEC-ODS-1` extended attribute, which `smbd` builds from, and writes to, the Files-11 file header. A mistake can corrupt a file
  ([docs/smbd.md](docs/smbd.md)).
- **Installers:** `SMB$INSTALL.COM` (the PCSI kit) creates an account, change the system command tables
  (`SMBCTL.CLD`) and the TCP/IP Services configuration, and add startup lines.
- **Limits:** SMB 2.0.2 only for the server, at most eight shares, no oplocks, leases, change notification or security descriptors. No SMB1.

Any account name, password or seed value in an example in this project's documents is for illustration only. Never use one on a system you care about.
Tested on one OpenVMS VAX V7.3 system with TCP/IP Services V5.1 only.

## Reporting a problem

Use GitHub's private vulnerability reporting on this repository (Security tab). For something that is not sensitive, open an issue. This
is a personal project with no support commitment and no response time.
