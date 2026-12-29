$! SMB$INSTALL.COM -- PCSI install command for the SMB kit.
$! Invoked by PRODUCT as @PCSI$SOURCE:[$WORK]SMB$INSTALL.COM after the
$! kit's [SMB$ROOT] files are in place.  Does what the standalone procedures
$! the installer (server) and SMBC_STARTUP.COM (client file system) do
$! for the build tree, but from the installed product root; the startup-file
$! edit follows the installer's pattern and the
$! structure (root resolution, account creation, service record, IVP).
$!
$! Needs a system manager: SYSPRV, CMKRNL, OPER, SYSNAM, CMEXEC, LOG_IO and
$! PHY_IO.  TCP/IP Services must be running.
$!
$! Layout (the same as the standalone procedures, so a kit install converges with
$! an existing manual one):
$!   [SMB$ROOT]                 the kit files (installed by PCSI)
$!   SYS$SYSDEVICE:[TCPIP$SMB]  service home: SMBD.EXE, SMBCTL.EXE, the ACP
$!                              images, the run and startup procedures, the
$!                              configuration files; [.LOG] the logs
$! The home directory belongs to the installer (the system manager who runs
$! PRODUCT); the service account only READS it, through an ACL that also
$! gives every file created in it a DEFAULT ACE of READ, so the service can
$! read what an administrator edits with SMBCTL.  Existing USERS.DAT,
$! SHARES.DAT and SEED.HEX are KEPT, never replaced.  The service account
$! password is generated on target and wiped (the account never logs in).
$ SET NOON
$ ON CONTROL_Y THEN GOTO abort
$ me = "SMB$INSTALL"
$ account = "TCPIP$SMB"
$ uic = "[3655,7]"
$ service = "SMBD"
$ procname = "TCPIP$SMBD"
$ port = "445"
$ dirname = "TCPIP$SMB"
$ home = "SYS$SYSDEVICE:[''dirname']"
$ logdir = "SYS$SYSDEVICE:[''dirname'.LOG]"
$ dcltab = "SYS$COMMON:[SYSLIB]DCLTABLES.EXE"
$ startup = "SYS$MANAGER:SYSTARTUP_VMS.COM"
$ olddef = F$ENVIRONMENT("DEFAULT")
$ WRITE SYS$OUTPUT "''me': installing SMB (server + client file system), service ''service' port ''port'"
$!
$! ---- 0. resolve the product root -------------------------------------------
$! PCSI installed the [SMB$ROOT] file clauses; find where they landed.  The
$! spec that works is "logicalname:[SMB$ROOT]SMBD.EXE": DCL translates the
$! logical and appends the [SMB$ROOT] spec to its value (measured on qual:
$! "SYS$COMMON:[SMB$ROOT]SMBD.EXE" finds the file with SYS$COMMON =
$! DUA0:[SYS0.SYSCOMMON.]).  Appending [SMB$ROOT] to the logical's *translated
$! value* as a raw string does NOT work (DCL re-parses it differently), and
$! F$SEARCH on a concrete device:[dir] needs the exact directory tree.
$! Candidates, in order:
$!   1. the PCSI logicals (under PRODUCT they name the install/staging areas);
$!   2. SYS$COMMON:[SMB$ROOT] -- where PCSI actually placed [SMB$ROOT] on
$!      qual (DUA0:[SYS0.SYSCOMMON.SMB$ROOT], also reachable as
$!      DISK$OVMSVAXSYS:[VMS$COMMON.SMB$ROOT]); this is the post-install
$!      fallback, since the PCSI logicals are gone by then (REMOVE, re-run);
$!   3. the system device's [VMS$COMMON.SMB$ROOT] and [SMB$ROOT] trees, for a
$!      site that installs elsewhere.
$! root is kept as the logical-form spec that found the file: it is a valid
$! DCL specification for the COPY/SET COMMAND/@ specs below, and it stays
$! resolvable as long as the logical exists (SYS$COMMON always does).
$ root = ""
$ cand = ""
$ IF F$TRNLNM("PCSI$DESTINATION") .NES. "" THEN cand = cand + "PCSI$DESTINATION "
$ IF F$TRNLNM("PCSI$SOURCE") .NES. "" THEN cand = cand + "PCSI$SOURCE "
$ cand = cand + "SYS$COMMON"
$rloop:
$ cand1 = F$ELEMENT(0," ",cand)
$ IF cand1 .EQS. "" THEN GOTO rstd
$ cand = F$ELEMENT(1," ",cand)
$ IF F$SEARCH(cand1 + ":[SMB$ROOT]SMBD.EXE") .NES. ""
$ THEN
$   root = cand1 + ":[SMB$ROOT]"
$   GOTO rfound
$ ENDIF
$ GOTO rloop
$rstd:
$!  2/3. the standard install locations (post-install: no PCSI logicals)
$ IF F$SEARCH("SYS$COMMON:[SMB$ROOT]SMBD.EXE") .NES. ""
$ THEN
$   root = "SYS$COMMON:[SMB$ROOT]"
$   GOTO rfound
$ ENDIF
$ IF F$SEARCH("SYS$SYSDEVICE:[VMS$COMMON.SMB$ROOT]SMBD.EXE") .NES. ""
$ THEN
$   root = "SYS$SYSDEVICE:[VMS$COMMON.SMB$ROOT]"
$   GOTO rfound
$ ENDIF
$ IF F$SEARCH("SYS$SYSDEVICE:[SMB$ROOT]SMBD.EXE") .NES. ""
$ THEN
$   root = "SYS$SYSDEVICE:[SMB$ROOT]"
$   GOTO rfound
$ ENDIF
$ WRITE SYS$OUTPUT "%''me'-F-NOROOT, cannot find the installed SMB$ROOT (no SMBD.EXE under the PCSI logicals, SYS$COMMON:[SMB$ROOT] or the system device's [VMS$COMMON.SMB$ROOT])"
$ EXIT 2
$rfound:
$ WRITE SYS$OUTPUT "''me': product root ''root'"
$!
$! ---- 1. privileges -----------------------------------------------------------
$ IF .NOT. F$PRIVILEGE("SYSPRV,CMKRNL,OPER,SYSNAM,CMEXEC,LOG_IO,PHY_IO")
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, run under PRODUCT as a system manager with SYSPRV, CMKRNL, OPER, SYSNAM, CMEXEC, LOG_IO and PHY_IO"
$   EXIT 2
$ ENDIF
$!
$! ---- 2. service account ------------------------------------------------------
$! does the account exist? (this DCL has no F$GETUAI: ask AUTHORIZE; without
$! SYSPRV it cannot tell).  The report is parsed by scanning it (measured on the VAX 2026-12-17: the post-SEARCH $STATUS is a
$! "%X..." string whose found / no-match distinction cannot be trusted).
$ IF F$TRNLNM("SYSUAF") .EQS. "" .AND. F$SEARCH("SYS$SYSTEM:SYSUAF.DAT") .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOUAF, no SYS$SYSTEM:SYSUAF.DAT and no logical SYSUAF: refusing to run AUTHORIZE"
$   EXIT 2
$ ENDIF
$ exists = 0
$ nopriv = 0
$ uicseen = 0
$ outf = "SYS$SCRATCH:SMB$INSTALL.OUT"
$ IF F$SEARCH(outf) .NES. "" THEN DELETE/NOLOG 'outf';*
$ DEFINE/USER SYS$OUTPUT 'outf'
$ DEFINE/USER SYS$INPUT NL:
$ SET DEFAULT SYS$SYSTEM
$ MCR AUTHORIZE SHOW 'account'
$ SET DEFAULT 'olddef'
$ DEFINE/USER SYS$ERROR NL:
$ DEFINE/USER SYS$OUTPUT NL:
$ uicnum = uic - "[" - "]"
$ OPEN/READ ain 'outf'
$ard: READ/END_OF_FILE=ardone ain aline
$ IF F$LOCATE("Username:", aline) .LT. F$LENGTH(aline) THEN exists = 1
$ IF F$LOCATE("NOPRIV", aline) .LT. F$LENGTH(aline) THEN nopriv = 1
$ IF F$LOCATE("NAOFIL", aline) .LT. F$LENGTH(aline) THEN nopriv = 1
$ IF F$LOCATE(''uicnum, aline) .LT. F$LENGTH(aline) THEN uicseen = 1
$ GOTO ard
$ardone:
$ CLOSE ain
$ IF nopriv
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, AUTHORIZE could not read SYSUAF: run under PRODUCT as a system manager with SYSPRV"
$   DELETE/NOLOG 'outf';*
$   EXIT 2
$ ENDIF
$ IF exists
$ THEN
$   WRITE SYS$OUTPUT "account ''account' exists; leaving it unchanged. As it is:"
$   SEARCH/NOHIGHLIGHT 'outf' "Username:","UIC:","Default:","LGICMD:","Flags:"
$   SEARCH/NOHIGHLIGHT/WINDOW=(0,1) 'outf' "Authorized Privileges","Default Privileges"
$!  the directories and files get owner UIC: it must be the account's own, or
$!  the service cannot use them
$   IF .NOT. uicseen
$   THEN
$     WRITE SYS$OUTPUT "%''me'-E-UIC, account ''account' does not have UIC ''uic'. Remove and reinstall, or align the directories to the account's own UIC."
$     DELETE/NOLOG 'outf';*
$     EXIT 2
$   ENDIF
$   DELETE/NOLOG 'outf';*
$ ELSE
$   DELETE/NOLOG 'outf';*
$   group = F$ELEMENT(0,",",F$EXTRACT(1,F$LENGTH(uic),uic))
$   WRITE SYS$OUTPUT "creating account ''account' (UIC ''uic'); no interactive, batch or remote login"
$   WRITE SYS$OUTPUT "accounts already in UIC group [''group',*]:"
$   DEFINE/USER SYS$OUTPUT SYS$OUTPUT
$   DEFINE/USER SYS$INPUT NL:
$   SET DEFAULT SYS$SYSTEM
$   MCR AUTHORIZE SHOW/BRIEF ['group',*]
$   SET DEFAULT 'olddef'
$!  The account never logs in (LOCKPWD, no interactive/batch/remote/network),
$!  so the password is not a secret -- AUTHORIZE simply must not store an
$!  empty one.  It is drawn on target from clock centiseconds sampled across
$!  a short work loop (bootstrap quality; the runtime randomness comes from
$!  the VMS state the server mixes in at every connection) and wiped.  8
$!  two-digit samples = 16 characters: AUTHORIZE rejects a password over 32
$!  characters with %UAF-E-PWDSYNTAX (measured on qual, V7.3: 32 adds, 33
$!  fails), so the draw stays well under that limit.
$   seedfile = "SYS$SCRATCH:SMB$INSTALL_SEED.TMP"
$   IF F$SEARCH(seedfile) .NES. "" THEN DELETE/ERASE/NOLOG 'seedfile';*
$   OPEN/WRITE sd 'seedfile'
$   n = 0
$   smp: t = F$TIME()
$   WRITE sd F$EXTRACT(21,2,t)
$   n = n + 1
$   m = 0
$   dly: m = m + 1
$   IF m .LT. 3000 THEN GOTO dly
$   IF n .LT. 8 THEN GOTO smp
$   WRITE sd ""
$   CLOSE sd
$   OPEN/READ sin 'seedfile'
$   pw = ""
$   spl: READ/END_OF_FILE=spdone sin sdl
$   IF sdl .NES. "" THEN pw = pw + sdl
$   GOTO spl
$ spdone:
$   CLOSE sin
$   IF F$LENGTH(pw) .LT. 8
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-PW, could not derive the account password"
$     DELETE/ERASE/NOLOG 'seedfile';*
$     EXIT 2
$   ENDIF
$   authfile = "SYS$SCRATCH:SMB$INSTALL.AUT"
$   IF F$SEARCH(authfile) .NES. "" THEN DELETE/NOLOG 'authfile';*
$   OPEN/WRITE cmd 'authfile'
$   WRITE cmd "ADD ''account' /UIC=''uic' /DEVICE=SYS$SYSDEVICE: /DIRECTORY=[''dirname'] -"
$   WRITE cmd " /OWNER=""SMB VMS service"" /ACCOUNT=TCPIP /PASSWORD=''pw' /NOPWDEXPIRED -"
$   WRITE cmd " /NOINTERACTIVE /NOBATCH /NOREMOTE /NETWORK -"
$   WRITE cmd " /FLAGS=(RESTRICTED,NODISUSER,NOCAPTIVE,LOCKPWD) /LGICMD=NL: /ENQLM=2000 -"
$   WRITE cmd " /PRIVILEGES=(NOALL,NETMBX,TMPMBX,IMPERSONATE,SYSPRV) /DEFPRIVILEGES=(NOALL,NETMBX,TMPMBX,IMPERSONATE)"
$   WRITE cmd "SHOW ''account'/FULL"
$   WRITE cmd "EXIT"
$   CLOSE cmd
$   DEFINE/USER SYS$INPUT 'authfile'
$   SET DEFAULT SYS$SYSTEM
$   RUN SYS$SYSTEM:AUTHORIZE
$   SET DEFAULT 'olddef'
$   DELETE/NOLOG 'authfile';*            ! the file held the password
$   DELETE/ERASE/NOLOG 'seedfile';*      ! and so did this one
$ ENDIF
$!  IMPERSONATE (default and authorized) and SYSPRV (authorized only): the
$!  mapped VMS user's $PERSONA_CREATE reads the authorization file and fails
$!  with SS$_NOSYSPRV without it, and smbd switches SYSPRV on only around that
$!  call (a default SYSPRV would give every connection mapped to "-" system-
$!  wide file access).  MODIFY adds; /DEFPRIVILEGES keeps them off by default.
$!  Idempotent, so it runs on every install (the kit's model always carries
$!  both; a site that wants otherwise adjusts after the install).
$ IF F$SEARCH("SYS$SCRATCH:SMB$INSTALL.AUT") .NES. "" THEN DELETE/NOLOG SYS$SCRATCH:SMB$INSTALL.AUT;*
$ authfile = "SYS$SCRATCH:SMB$INSTALL.AUT"
$ OPEN/WRITE cmd 'authfile'
$ WRITE cmd "MODIFY ''account' /PRIVILEGES=(NOALL,NETMBX,TMPMBX,IMPERSONATE,SYSPRV) /DEFPRIVILEGES=(NOALL,NETMBX,TMPMBX,IMPERSONATE)"
$ WRITE cmd "SHOW ''account'"
$ WRITE cmd "EXIT"
$ CLOSE cmd
$ DEFINE/USER SYS$INPUT 'authfile'
$ SET DEFAULT SYS$SYSTEM
$ RUN SYS$SYSTEM:AUTHORIZE
$ SET DEFAULT 'olddef'
$ DELETE/NOLOG 'authfile';*
$!
$! ---- 3. directories ----------------------------------------------------------
$! The home directory belongs to whoever installs (and later runs SMBCTL with
$! SYSPRV); the service account only READS it.  Its ACL gives the service
$! read+execute on the directory and, as a DEFAULT ACE inherited by every file
$! created in it, READ on each file, so a file that SMBCTL writes (owned by
$! the administrator) is still readable by the service, and no other account
$! (the group TCPIP$AUX is shared with other TCP/IP services) is.  The ACEs
$! are added before any file is copied.  Only the log directory is the
$! service's own.
$ homedir = "SYS$SYSDEVICE:[000000]''dirname'.DIR"
$ CALL do "CREATE/DIRECTORY ''home' /PROTECTION=(S:RWE,O:RWE,G,W)"
$ CALL do "SET SECURITY/CLASS=FILE/ACL=((IDENTIFIER=''uic',ACCESS=READ+EXECUTE),(IDENTIFIER=''uic',OPTIONS=DEFAULT,ACCESS=READ)) ''homedir'"
$ CALL do "CREATE/DIRECTORY ''logdir' /OWNER_UIC=''uic' /PROTECTION=(S:RWE,O:RWE,G,W)"
$ CALL do "SET DIRECTORY/VERSION_LIMIT=0 ''logdir'"                                      ! no limit: SMBD_AUX_RUN.COM purges (see there)
$!
$! ---- 4. files ------------------------------------------------------------------
$! copied AFTER the ACL is in place so each file inherits the service's read
$! access.  SMBD.EXE is copied (a new version) on every run: every connection
$! starts a fresh process from the home image, so an upgrade needs no restart.
$! The ACP images (SMBACP.EXE, SMBDRIVER.EXE) are copied by SMBC_STARTUP in
$! step 6, with the driver-load semantics; SMBCTL.EXE is refreshed there too.
$ CALL do "COPY/LOG ''root'SMBD.EXE ''home'SMBD.EXE"
$ CALL do "COPY/LOG ''root'SMBCTL.CLD ''home'SMBCTL.CLD"
$ CALL do "COPY/LOG ''root'SMBD_AUX_RUN.COM ''home'SMBD_AUX_RUN.COM"
$ CALL do "COPY/LOG ''root'SMB_HELP_INSTALL.COM ''home'SMB_HELP_INSTALL.COM"
$ CALL do "COPY/LOG ''root'SMBCTL_DCLTABLES.COM ''home'SMBCTL_DCLTABLES.COM"
$ CALL do "COPY/LOG ''root'SMA_DISMOUNT_ALL.COM ''home'SMA_DISMOUNT_ALL.COM"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMBD.EXE"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMBCTL.CLD"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMBD_AUX_RUN.COM"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMB_HELP_INSTALL.COM"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMBCTL_DCLTABLES.COM"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMA_DISMOUNT_ALL.COM"
$!
$! ---- 4b. configuration: created once, kept after that --------------------------
$! The share and user registry is the administrator's once it exists (SMBCTL
$! edits it): a rerun never overwrites users, hashes or shares.  A fresh
$! install gets comment-only templates: the server has no usable share and
$! refuses connections until  SMBCTL ADD SHARE / ADD USER  (SMB_INSTALL.TXT).
$ usersf = "''home'USERS.DAT"
$ sharesf = "''home'SHARES.DAT"
$ IF F$SEARCH(usersf) .EQS. ""
$ THEN
$   OPEN/WRITE ud 'usersf'
$   WRITE ud "! USERS.DAT -- the SMB user registry: one line per user,"
$   WRITE ud "!   <ntname> <ntowf-hex-32> <vmsuser-or-dash>"
$   WRITE ud "! Manage it with  SMBCTL ADD USER <name> /VMS_USER=<vmsuser>  (the"
$   WRITE ud "! password is asked twice, never a command line) or /HASH=<hex32>."
$   WRITE ud "! This template has no users: every logon is refused until one is added."
$   CLOSE ud
$   WRITE SYS$OUTPUT "''home'USERS.DAT created (no users: add them with SMBCTL)"
$ ENDIF
$ IF F$SEARCH(sharesf) .EQS. ""
$ THEN
$   OPEN/WRITE sf 'sharesf'
$   WRITE sf "! SHARES.DAT -- the SMB share registry: one line per share,"
$   WRITE sf "!   <name> <root-directory> [=rw|=ro] [comment]"
$   WRITE sf "! Manage it with  SMBCTL ADD SHARE <name> <root> [/WRITE]  (at most 8"
$   WRITE sf "! shares; the root must be an existing directory the mapped VMS user can read)."
$   WRITE sf "! This template has no shares: the server refuses connections until one is added."
$   CLOSE sf
$   WRITE SYS$OUTPUT "''home'SHARES.DAT created (no shares: add them with SMBCTL)"
$ ENDIF
$! the hashes and the seed: the owner and the system only; the service reads
$! them through the inherited ACE (SMBCTL reads the seed through its installed
$! READALL, on only around that use)
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G,W) ''home'USERS.DAT"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G,W:R) ''home'SHARES.DAT"
$!
$! ---- 4c. the entropy seed -------------------------------------------------------
$! smbd refuses every connection without a seed of at least 64 hex digits (SMBD_ENTROPY_SOURCE).  The server
$! uses the seed up: on every connection it overwrites SEED.HEX in place with a fresh seed drawn from its DRBG
$! (src/lib/rng.c), so the seed that was installed does not survive the first connection and no second version
$! of the file exists.  SMB_SEED.COM makes the file in the form that allows that, protects it and erases
$! the file it was made from.
$!   SMB$SEED_FILE defined   its value names a file of random hex digits made on a trusted machine
$!                           (SMB_INSTALL.TXT, "The entropy seed"): installed, then erased in every version.
$!                           PRODUCT does not pass process logicals on: define it in the SYSTEM table
$!                           (DEFINE/SYSTEM); this procedure deassigns it once it has used the file;
$!   nothing defined, none   a BOOTSTRAP seed is made here from clock samples: WEAK, replace it;
$!   a seed already there    kept (and converted to the form above if it is an older one).
$ seedf = "''home'SEED.HEX"
$ CALL do "COPY/LOG ''root'SMB_SEED.COM ''home'SMB_SEED.COM"
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMB_SEED.COM"
$ supplied = F$TRNLNM("SMB$SEED_FILE")
$ IF supplied .NES.  ""
$ THEN
$   IF F$SEARCH(supplied) .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-NOSEED, SMB$SEED_FILE names ''supplied', which does not exist"
$     EXIT 2
$   ENDIF
$   WRITE SYS$OUTPUT "installing the seed you supplied (SMB$SEED_FILE = ''supplied'); it is erased afterwards"
$   @'home'SMB_SEED "''supplied'" "''home'" "''uic'"
$   seedsts = $STATUS
$   IF F$TRNLNM("SMB$SEED_FILE","LNM$SYSTEM") .NES. "" THEN DEASSIGN/SYSTEM SMB$SEED_FILE
$   IF .NOT. seedsts
$   THEN
$     WRITE SYS$OUTPUT "%''me'-F-SEED, SMB_SEED did not install the seed"
$     EXIT 2
$   ENDIF
$ ELSE
$   IF F$SEARCH(seedf) .EQS. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-W-WEAKSEED, making a BOOTSTRAP seed here from clock samples: WEAK on an emulated machine. For anything that matters make 64+ hex digits on a trusted machine and run @''home'SMB_SEED (SMB_INSTALL.TXT)"
$     bootf = "SYS$SCRATCH:SMB$INSTALL_BOOT.TMP"
$     IF F$SEARCH(bootf) .NES. "" THEN DELETE/ERASE/NOLOG 'bootf';*
$     OPEN/WRITE sd 'bootf'
$     n = 0
$     smp2: t = F$TIME()
$     WRITE sd F$EXTRACT(21,2,t)
$     n = n + 1
$     m = 0
$     dly2: m = m + 1
$     IF m .LT. 3000 THEN GOTO dly2
$     IF n .LT. 48 THEN GOTO smp2
$     WRITE sd ""
$     CLOSE sd
$     @'home'SMB_SEED "''bootf'" "''home'" "''uic'"
$     IF .NOT. $STATUS
$     THEN
$       WRITE SYS$OUTPUT "%''me'-F-SEED, SMB_SEED did not make the bootstrap seed"
$       IF F$SEARCH(bootf) .NES. "" THEN DELETE/ERASE/NOLOG 'bootf';*
$       EXIT 2
$     ENDIF
$   ELSE
$     IF F$FILE_ATTRIBUTES(seedf,"RFM") .NES. "STMLF"
$     THEN
$       WRITE SYS$OUTPUT "''seedf' exists in an older form: converting it so the server can replace it after use"
$       @'home'SMB_SEED "''seedf'" "''home'" "''uic'"
$     ELSE
$       WRITE SYS$OUTPUT "''seedf' exists: kept as it is"
$       PURGE/ERASE/NOLOG 'seedf'
$     ENDIF
$   ENDIF
$ ENDIF
$ CALL do "DIRECTORY/SECURITY ''home'"
$!
$! ---- 5. server logicals and the generated startup procedures --------------------
$! System logicals and the SMBCTL symbol DO NOT SURVIVE A REBOOT: they are
$! defined now for this session and written to two procedures the startup files
$! run (the SMB block in SYSTARTUP_VMS.COM is added in step 7).  The service
$! itself needs neither: SMBD_AUX_RUN.COM defines its own process logicals, so
$! a reboot only affects SMBCTL.  Like TCPIP$PROXY and TCPIP$EXPORT (the NFS
$! server's databases): the system table, executive mode.
$ CALL do "DEFINE/SYSTEM/EXECUTIVE_MODE/NOLOG SMBD$SHARES ''home'SHARES.DAT"
$ CALL do "DEFINE/SYSTEM/EXECUTIVE_MODE/NOLOG SMBD$USERS ''home'USERS.DAT"
$ CALL do "DEFINE/SYSTEM/EXECUTIVE_MODE/NOLOG SMBC$SMBCTL ''home'SMBCTL.EXE"
$ OPEN/WRITE lg 'home'SMBD_LOGICALS.COM
$ WRITE lg "$! Run from SYSTARTUP_VMS.COM at every boot (system logicals in executive mode: needs SYSNAM and CMEXEC; for SMBCTL, not for the service)."
$ WRITE lg "$! Written by SMB$INSTALL.COM (the SMB kit)."
$ WRITE lg "$ DEFINE/SYSTEM/EXECUTIVE_MODE/NOLOG SMBD$SHARES ''home'SHARES.DAT"
$ WRITE lg "$ DEFINE/SYSTEM/EXECUTIVE_MODE/NOLOG SMBD$USERS ''home'USERS.DAT"
$ WRITE lg "$! the image the SMBCTL verb of the system command table runs"
$ WRITE lg "$ DEFINE/SYSTEM/EXECUTIVE_MODE/NOLOG SMBC$SMBCTL ''home'SMBCTL.EXE"
$ WRITE lg "$! the online help (HELP SMBCTL): HLP$LIBRARY_n is a system logical too"
$ WRITE lg "$ @''home'SMB_HELP_INSTALL REGISTER"
$ WRITE lg "$ EXIT 1"
$ CLOSE lg
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMBD_LOGICALS.COM"
$ OPEN/WRITE lg 'home'SMBD_LOGIN.COM
$ WRITE lg "$! Run from SYLOGIN.COM or an administrator's LOGIN.COM: a symbol lasts one login."
$ WRITE lg "$! Written by SMB$INSTALL.COM (the SMB kit); the SMBCTL verb of the system"
$ WRITE lg "$! command table covers every login and batch job without it."
$ WRITE lg "$ IF F$TYPE(SMBCTL) .NES. """" THEN DELETE/SYMBOL/GLOBAL SMBCTL"
$ WRITE lg "$ IF F$SEARCH(""''home'SMBCTL.CLD"") .NES. """""
$ WRITE lg "$ THEN"
$ WRITE lg "$   SET COMMAND ''home'SMBCTL.CLD"
$ WRITE lg "$ ELSE"
$ WRITE lg "$   SMBCTL :== $''home'SMBCTL.EXE"
$ WRITE lg "$ ENDIF"
$ WRITE lg "$ EXIT 1"
$ CLOSE lg
$ CALL do "SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) ''home'SMBD_LOGIN.COM"
$!
$! ---- 5a. SMBCTL in the system command table ------------------------------------
$! Every login and batch job has the command (nothing to do when it is there
$! already; the procedure keeps DCLTABLES.EXE_PRE_SMBCTL and is re-runnable).
$! The verb runs the image the system logical SMBC$SMBCTL names (defined above).
$ CALL do "@''home'SMBCTL_DCLTABLES ''home'SMBCTL.CLD"
$!
$! ---- 6. the client file system --------------------------------------------------
$! SMBC_STARTUP (the standalone procedure, unchanged) installs SMBACP.EXE,
$! SMBDRIVER.EXE and SMBCTL.EXE into the home, writes SMB_LOGIN.COM, installs
$! SMBCTL with its privileges (CMKRNL for the mount plumbing, READALL for the
$! seed), loads the driver and connects SMA0: (the template unit: every mount
$! clones SMA1:, SMA2:, ...), defines the client logicals, makes the client
$! UUID on the first start and registers the help.  Parameters: build
$! directory = the product root, the SMBCTL image from the root, the home.
$ CALL do "@''root'SMBC_STARTUP ''root' ''root'SMBCTL.EXE ''home'"
$ IF .NOT. $STATUS
$ THEN
$   WRITE SYS$OUTPUT "%''me'-W-CLIENT, SMBC_STARTUP reported a problem above; the server side is installed (see the SMB$STARTUP message)"
$ ENDIF
$!
$! ---- 7. the SYSTARTUP_VMS.COM block ---------------------------------------------
$! One marker-delimited block defines the server logicals and starts the
$! client file system at every boot (SMBC_BOOT_ENABLE.COM's placement rule:
$! before the final $ EXIT; the block is idempotent by its markers, the old
$! file is kept, and the protection of the original is restored -- a renamed
$! file keeps its own).  A VMS upgrade replaces SYSTARTUP_VMS.COM: run the
$! kit install again (or re-add the block by hand from SMB_INSTALL.TXT).
$ b_begin = "$! BEGIN SMB (SMB$INSTALL.COM)"
$ b_end = "$! END SMB"
$ syfile = F$SEARCH(startup)
$ IF syfile .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-W-NOSTARTUP, ''startup' not found: add the block by hand (SMB_INSTALL.TXT)"
$ ELSE
$   syfile = F$PARSE(syfile,,,"DEVICE") + F$PARSE(syfile,,,"DIRECTORY") + F$PARSE(syfile,,,"NAME") + F$PARSE(syfile,,,"TYPE")
$   prot = F$FILE_ATTRIBUTES(syfile,"PRO")
$   hasblock = 0
$   OPEN/READ xin 'syfile'
$   xrd: READ/END_OF_FILE=xdone xin line
$   IF F$EXTRACT(0,F$LENGTH(b_begin),line) .EQS. b_begin THEN hasblock = 1
$   GOTO xrd
$ xdone:
$   CLOSE xin
$   IF hasblock
$   THEN
$     WRITE SYS$OUTPUT "''me': ''startup' already runs the SMB block: not changed"
$   ELSE
$!    find the last "$ EXIT" record (the insertion point)
$     exitline = 0
$     i = 0
$     OPEN/READ yin 'syfile'
$     yrd: READ/END_OF_FILE=ydone yin line
$     i = i + 1
$     up = F$EDIT(line,"UPCASE,TRIM,COMPRESS")
$     IF up .EQS. "$ EXIT" .OR. up .EQS. "$EXIT" THEN exitline = i
$     GOTO yrd
$ ydone:
$     CLOSE yin
$     IF exitline .EQS. "0"
$     THEN
$       WRITE SYS$OUTPUT "%''me'-W-NOEXIT, no ""$ EXIT"" record in ''syfile': the block was not added (add it by hand, SMB_INSTALL.TXT)"
$     ELSE
$       CALL do "COPY/LOG ''syfile' ''syfile'_BEFORE_SMB"
$       new = syfile + "_NEW"
$       OPEN/READ xin 'syfile'
$       OPEN/WRITE xout 'new'
$       done = 0
$       i = 0
$       zrd: READ/END_OF_FILE=zdone xin line
$       i = i + 1
$       IF .NOT. done .AND. i .EQ. exitline
$       THEN
$         WRITE xout b_begin
$         WRITE xout "$! SMB server logicals (executive mode) and online-help registration"
$         WRITE xout "$ @''home'SMBD_LOGICALS"
$         WRITE xout "$ IF F$SEARCH(""''home'SMBC_STARTUP.COM"") .NES. """" THEN @''home'SMBC_STARTUP BOOT"
$         WRITE xout b_end
$         done = 1
$       ENDIF
$       WRITE xout line
$       GOTO zrd
$ zdone:
$       IF .NOT. done THEN WRITE xout b_begin
$       CLOSE xin
$       CLOSE xout
$       CALL do "RENAME/LOG 'new' 'syfile'"
$       IF .NOT. $STATUS
$       THEN
$         WRITE SYS$OUTPUT "%''me'-E-RENAME, ''syfile' was not changed (the new file is 'new')"
$       ELSE
$         CALL do "SET FILE/PROTECTION=(''prot') 'syfile'"
$         WRITE SYS$OUTPUT "''me': ''syfile' now runs the SMB block at every boot (the old one is ''syfile'_BEFORE_SMB)"
$       ENDIF
$     ENDIF
$   ENDIF
$ ENDIF
$!
$! ---- 8. the service ----------------------------------------------------------------
$! SET SERVICE replaces the whole record and a changed port needs a new one:
$! delete it, make it again.  The run procedure defines its own process
$! logicals, so the service needs neither the startup logicals nor the command
$! table (SMBD_LOGICALS / SMBCTL_DCLTABLES are for SMBCTL).
$ CALL do "TCPIP DISABLE SERVICE ''service'"
$ CALL delsvc
$ CALL do "TCPIP SET SERVICE ''service' /PORT=''port' /PROTOCOL=TCP /USER_NAME=''account' /PROCESS_NAME=''procname' /FILE=''home'SMBD_AUX_RUN.COM /LIMIT=8"
$ CALL do "TCPIP ENABLE SERVICE ''service'"
$! Persist the enable: TCPIP ENABLE SERVICE is for the running system only;
$! add only if the configuration's enable list does not already have it.
$! Re-adding an existing entry fails with %TCPIP-E-CONFIGERROR / -SYSTEM-F-
$! BADPARAM (measured 2026-12-20 on qual, V7.3 + TCPIP V5.1-15).  SHOW
$! /OUTPUT captures the list to a file; the comma-padded " NAME," token match
$! finds the service at the start, middle or end of the list.
$ cfgf = "SYS$SCRATCH:SMB$INSTALL.CFG"
$ IF F$SEARCH(cfgf) .NES. "" THEN DELETE/NOLOG 'cfgf';*
$ TCPIP SHOW CONFIGURATION ENABLE SERVICE /OUTPUT='cfgf'
$ tok = " " + service + ","
$ inCfg = 0
$ IF F$SEARCH(cfgf) .NES. ""
$ THEN
$   OPEN/READ cfg 'cfgf'
$ cfgloop:
$   READ/END_OF_FILE=cfgdone cfg line
$   IF F$LOCATE(tok, " "+line+",") .LT. F$LENGTH(" "+line+",") THEN inCfg = 1
$   GOTO cfgloop
$ cfgdone:
$   CLOSE cfg
$   DELETE/NOLOG 'cfgf';*
$ ENDIF
$ IF inCfg
$ THEN
$   WRITE SYS$OUTPUT "note: ''service' is already enabled in the configuration; left as is"
$ ELSE
$   CALL do "TCPIP SET CONFIGURATION ENABLE SERVICE ''service'"
$ ENDIF
$ CALL do "TCPIP SHOW SERVICE ''service' /FULL"
$!
$! ---- 9. IVP ---------------------------------------------------------------------
$ ivp = 1
$ IF F$SEARCH("''home'SMBD.EXE") .EQS. "" THEN ivp = 0
$ IF F$SEARCH("''home'SMBCTL.EXE") .EQS. "" THEN ivp = 0
$ IF F$SEARCH("''home'SMBD_AUX_RUN.COM") .EQS. "" THEN ivp = 0
$ IF F$SEARCH("''home'SEED.HEX") .EQS. "" THEN ivp = 0
$ IF F$SEARCH("''home'SHARES.DAT") .EQS. "" THEN ivp = 0
$ IF .NOT. F$GETDVI("SMA0:", "EXISTS") THEN ivp = 0
$ IF .NOT. ivp
$ THEN
$   WRITE SYS$OUTPUT "%''me'-W-IVP, an expected file or the SMA0: unit is missing; see the steps above"
$ ELSE
$   WRITE SYS$OUTPUT "''me'-I-IVP, images, procedures, seed, registry and the SMA0: unit are in place"
$ ENDIF
$ WRITE SYS$OUTPUT "done. Next (SMB_INSTALL.TXT has the details):"
$ WRITE SYS$OUTPUT "  1. SMBCTL ADD USER <name> /VMS_USER=<vmsuser>   (the password is asked twice; never a command line)"
$ WRITE SYS$OUTPUT "  2. SMBCTL ADD SHARE <name> <root-directory> /WRITE   (the root must be a directory the mapped VMS user can read)"
$ WRITE SYS$OUTPUT "  3. from a client:  \\vms-host\share  (Windows net use, macOS, Samba); logs: ''logdir'SMBD.LOG, .ERR"
$ WRITE SYS$OUTPUT "  4. to mount a remote share here:  SMBCTL MOUNT \\server\share user ""password""   (unit SMA1:, SMA2:, ...)"
$ WRITE SYS$OUTPUT "Update the image: reinstall this kit, or COPY a new SMBD.EXE over ''home'SMBD.EXE (every connection starts a fresh process, so nothing restarts)."
$ EXIT 1
$!
$abort:
$ SET DEFAULT 'olddef'
$ WRITE SYS$OUTPUT "''me': interrupted; some steps may have been done. It is safe to run again."
$ EXIT 2
$!
$do: SUBROUTINE
$ WRITE SYS$OUTPUT "$ ''P1'"
$ 'P1'
$ EXIT 1
$ENDSUBROUTINE
$!
$delsvc: SUBROUTINE
$! TCPIP SET NOSERVICE asks for confirmation; /NOCONFIRM suppresses the
$! prompt (measured 2026-12-20 on qual, V7.3 + TCPIP V5.1-15).  A service
$! that does not exist yet makes this fail; SET NOON carries on.
$ WRITE SYS$OUTPUT "$ TCPIP SET NOSERVICE ''service' /NOCONFIRM"
$ TCPIP SET NOSERVICE 'service' /NOCONFIRM
$ EXIT 1
$ENDSUBROUTINE
