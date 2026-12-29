$! SMBC_STARTUP.COM -- start the SMB client file system: install the images in [TCPIP$SMB], load the driver (SMA0:, the template unit), define the
$! system logicals, write SMB_LOGIN.COM, and make the client UUID on the first start. Run as SYSTEM at boot (SYS$MANAGER:SYSTARTUP_VMS.COM) or by
$! hand; running it again replaces the images with the build's and changes nothing else that is in place. Background: docs/smb-acp.md (template
$! unit), 3.8.10 (client UUID, startup).
$!
$!   @SMBC_STARTUP  [build-directory]  [smbctl-image]  [home]  [DRYRUN]       install from a build and start (by hand)
$!   @SMBC_STARTUP  BOOT  [DRYRUN]                                            start what is installed (SYSTARTUP_VMS.COM)
$!      BOOT             use only the files already in <home>: nothing is copied or written there, so a build that was never tried cannot
$!                       be installed by a reboot. Loads <home>SMBDRIVER.EXE, installs SMBCTL, defines the logicals, registers the help.
$!      build-directory  where SMBDRIVER.EXE and SMBACP.EXE were built (default DUA0:[SMB.PROBE])
$!      smbctl-image     SMBCTL.EXE as built (default DUA0:[SMB.SRC]SMBCTL.EXE)
$!      home             where the images and SMB_LOGIN.COM are installed (default SYS$SYSDEVICE:[TCPIP$SMB], the directory of the SMB server; the
$!                       server's installer, the installer, makes it)
$!      DRYRUN           print what would be done, do nothing (it may stand in any of the parameter places)
$!
$! Steps: 1 check privilege (CMKRNL, SYSNAM, LOG_IO, PHY_IO) and the files; 2 copy SMBACP.EXE and SMBCTL.EXE into <home> (world: read+execute), write
$!        <home>SMB_LOGIN.COM (world readable: it defines the symbol SMBCTL, the way TCPIP$DEFINE_COMMANDS defines TCPIP's; put   $ @<home>SMB_LOGIN
$!        in SYLOGIN.COM; it runs SET COMMAND SMBCTL.CLD, copied from the build directory of SMBCTL.EXE, so that DCL parses SMBCTL's qualifiers; without the
$!        .CLD it defines the foreign command as before); 3 load the driver and connect SMA0: unless it is there (its unit initialisation marks SMA0: as the template: every
$!        mount clones SMA1:, SMA2:, ...); 4 define the system logicals SMBC$ACP (the ACP image, used by the mount), SMBC$CLIENTID (the file with
$!        the client UUID, default SYS$MANAGER:SMBC_CLIENTID.DAT) and SMBC$SMBCTL; 5 **make the client UUID if the file is not there** (SMBCTL does it
$!        on its first use, the way a client does: a UUID per node, kept in the file, sent as the ClientGuid of every mount; servers keep state
$!        per GUID, so it must stay the same), make the file world-readable and show it.
$!        6 **install the online help** (HELP SMBCTL): copies SMB_HELP_INSTALL.COM into <home>, builds SYS$HELP:SMBHELP.HLB from SMBCTL.HLP (next to
$!        SMBCTL.EXE; when the source is not there it only registers the library that is in SYS$HELP:) and registers it as an auxiliary help library
$!        (HLP$LIBRARY_n, a system logical: lost at reboot, so this procedure does it at every boot). A help failure never stops the start.
$!        It does not mount anything: SMBCTL MOUNT \\server\share user "password" (needs CMKRNL).
$!
$ SET NOON
$ drvdir = "DUA0:[SMB.PROBE]"
$ ctlimg = "DUA0:[SMB.SRC]SMBCTL.EXE"
$ home   = "SYS$SYSDEVICE:[TCPIP$SMB]"
$ dry = 0
$ boot = 0
$ i = 1
$ ARGS:
$ IF i .GT. 4 THEN GOTO ARGSDONE
$ a = P'i'
$ IF a .EQS. "DRYRUN"
$ THEN
$   dry = 1
$ ELSE
$   IF a .EQS. "BOOT"
$   THEN
$     boot = 1
$     a = ""
$   ENDIF
$   IF a .NES. ""
$   THEN
$     IF i .EQ. 1 THEN drvdir = a
$     IF i .EQ. 2 THEN ctlimg = a
$     IF i .EQ. 3 THEN home = a
$   ENDIF
$ ENDIF
$ i = i + 1
$ GOTO ARGS
$ ARGSDONE:
$ IF boot
$ THEN
$   drvdir = home
$   ctlimg = home + "SMBCTL.EXE"
$ ENDIF
$ idfile = "SYS$MANAGER:SMBC_CLIENTID.DAT"
$ acpimg = drvdir + "SMBACP.EXE"
$ homectl = home + "SMBCTL.EXE"
$ homeacp = home + "SMBACP.EXE"
$ homelogin = home + "SMB_LOGIN.COM"
$ homecld = home + "SMBCTL.CLD"
$ ctlcld = F$PARSE(ctlimg,,,"DEVICE") + F$PARSE(ctlimg,,,"DIRECTORY") + "SMBCTL.CLD"
$!
$! 1 privilege and files
$ IF .NOT. F$PRIVILEGE("CMKRNL,SYSNAM,LOG_IO,PHY_IO")
$ THEN
$   WRITE SYS$OUTPUT "SMBC_STARTUP-F-NOPRIV, CMKRNL, SYSNAM, LOG_IO and PHY_IO are needed (run as SYSTEM)"
$   EXIT 2
$ ENDIF
$ IF F$SEARCH(drvdir + "SMBDRIVER.EXE") .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SMBC_STARTUP-F-NODRIVER, ''drvdir'SMBDRIVER.EXE not found"
$   EXIT 2
$ ENDIF
$ IF F$SEARCH(acpimg) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SMBC_STARTUP-F-NOACP, ''acpimg' not found"
$   EXIT 2
$ ENDIF
$ IF F$SEARCH(ctlimg) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SMBC_STARTUP-F-NOSMBCTL, ''ctlimg' not found"
$   EXIT 2
$ ENDIF
$ IF dry THEN WRITE SYS$OUTPUT "SMBC_STARTUP-I-DRYRUN, nothing will be changed"
$!
$! 2 the images and SMB_LOGIN.COM in <home>
$ IF F$PARSE(home,,,"DEVICE","SYNTAX_ONLY") .EQS. "" THEN GOTO NOHOME
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "  would: INSTALL ADD ''homectl' with CMKRNL,WORLD,READALL (SMBCTL's privileges for ordinary users)"
$   IF .NOT. boot THEN WRITE SYS$OUTPUT "  would: COPY ''acpimg' ''homeacp'  and  ''ctlimg' ''homectl'  (world: read+execute)"
$   IF .NOT. boot THEN WRITE SYS$OUTPUT "  would: COPY ''ctlcld' ''homecld'  and write ''homelogin' (world readable)"
$ ELSE
$   IF F$SEARCH(home + "*.*") .EQS. "" .AND. F$SEARCH("SYS$SYSDEVICE:[000000]TCPIP$SMB.DIR") .EQS. ""
$   THEN
$     CREATE/DIRECTORY/PROTECTION=(S:RWE,O:RWE,G:RE,W:E) 'home'
$   ENDIF
$  IF .NOT. boot
$  THEN
$   COPY/LOG 'acpimg' 'homeacp'
$   COPY/LOG 'ctlimg' 'homectl'
$   SET FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'homeacp','homectl'
$!  what a boot needs beside them: the driver and this procedure
$   COPY/LOG 'drvdir'SMBDRIVER.EXE 'home'SMBDRIVER.EXE
$!  strip the version off this procedure's own spec: COPY of a version-qualified
$!  source inherits that version for the output name instead of superseding
$!  (measured on qual: source ;1 -> output ;1; re-run against the existing ;1
$!  gives %COPY-E-OPENOUT / -RMS-E-FEX). A bare source supersedes normally.
$   selfsrc = F$ELEMENT(0, ";", F$ENVIRONMENT("PROCEDURE"))
$   COPY/LOG 'selfsrc' 'home'SMBC_STARTUP.COM
$   SET FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'home'SMBDRIVER.EXE,'home'SMBC_STARTUP.COM
$   PURGE/KEEP=2 'home'SMBDRIVER.EXE,'home'SMBC_STARTUP.COM
$!  the command definition (SET COMMAND, in SMB_LOGIN.COM) next to the image: without it SMBCTL stays a foreign command
$   IF F$SEARCH(ctlcld) .NES. ""
$   THEN
$     COPY/LOG 'ctlcld' 'homecld'
$     SET FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'homecld'
$     PURGE/KEEP=2 'homecld'
$   ELSE
$     WRITE SYS$OUTPUT "SMBC_STARTUP-W-NOCLD, ''ctlcld' not found: SMBCTL stays a foreign command (no DCL qualifiers)"
$   ENDIF
$  ENDIF
$!  SMBCTL runs the mount plumbing (CMKRNL) and reads the server's seed file (READALL) for ordinary users: installed with both, which it switches off at start
$!  and on only around those two uses (docs/smb-acp.md section 9). INSTALL is redone at every boot (this procedure), and for a replaced image: REMOVE first.
$   SET NOON
$   INSTALL :== $SYS$SYSTEM:INSTALL/COMMAND_MODE
$   IF F$FILE_ATTRIBUTES(homectl,"KNOWN") THEN INSTALL REMOVE 'homectl'
$   INSTALL ADD 'homectl' /OPEN/HEADER/SHARED/PRIVILEGED=(CMKRNL,WORLD,READALL)
$   SET ON
$  IF .NOT. boot
$  THEN
$   PURGE/KEEP=2 'homeacp','homectl'
$   OPEN/WRITE lg 'homelogin'
$   WRITE lg "$! SMB_LOGIN.COM -- defines the SMBCTL command (SMB client file system: MOUNT, SHOW MOUNTS, SHOW CLIENT; SMB server administration)."
$   WRITE lg "$! Run from SYLOGIN.COM or a LOGIN.COM:   $ @''home'SMB_LOGIN      (written by SMBC_STARTUP.COM; the way TCPIP$DEFINE_COMMANDS.COM does it for TCPIP)"
$   WRITE lg "$! the DCL command (SMBCTL.CLD: DCL parses the qualifiers) when the definition is there, else a foreign command"
$   WRITE lg "$ IF F$SEARCH(""''homecld'"") .NES. """""
$   WRITE lg "$ THEN"
$   WRITE lg "$   SET COMMAND ''homecld'"
$   WRITE lg "$   IF F$TYPE(SMBCTL) .NES. """" THEN DELETE/SYMBOL/GLOBAL SMBCTL"
$   WRITE lg "$ ELSE"
$   WRITE lg "$   SMBCTL :== $''homectl'"
$   WRITE lg "$ ENDIF"
$   WRITE lg "$ EXIT 1"
$   CLOSE lg
$   SET FILE/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'homelogin'
$   WRITE SYS$OUTPUT "SMBC_STARTUP-I-INSTALLED, ''homeacp', ''homectl', ''homecld' and ''homelogin' are in place (world: read+execute)"
$  ENDIF
$ ENDIF
$ GOTO HOMEDONE
$ NOHOME:
$ WRITE SYS$OUTPUT "SMBC_STARTUP-F-BADHOME, ''home' is not a directory specification"
$ EXIT 2
$ HOMEDONE:
$!
$! 3 the driver: SMA0: (the template unit)
$ IF F$GETDVI("SMA0:", "EXISTS")
$ THEN
$   WRITE SYS$OUTPUT "SMBC_STARTUP-I-LOADED, SMA0: is already there: driver not loaded again"
$ ELSE
$   IF dry
$   THEN
$     WRITE SYS$OUTPUT "  would: SYSGEN LOAD ''drvdir'SMBDRIVER  and  CONNECT SMA0/NOADAPTER/DRIVERNAME=SMBDRIVER"
$   ELSE
$     DEFINE/PROCESS SMBC$DRVDIR 'drvdir'
$     RUN SYS$SYSTEM:SYSGEN
LOAD SMBC$DRVDIR:SMBDRIVER
CONNECT SMA0/NOADAPTER/DRIVERNAME=SMBDRIVER
EXIT
$     DEASSIGN/PROCESS SMBC$DRVDIR
$     IF F$GETDVI("SMA0:", "EXISTS")
$     THEN
$       WRITE SYS$OUTPUT "SMBC_STARTUP-I-LOADED, SMBDRIVER loaded, SMA0: connected (the template unit)"
$     ELSE
$       WRITE SYS$OUTPUT "SMBC_STARTUP-F-NOUNIT, SMA0: does not exist after the load: see SYSGEN"
$       EXIT 2
$     ENDIF
$   ENDIF
$ ENDIF
$!
$! 4 logicals (system, executive mode: the mount code and every user see them)
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "  would: DEFINE/SYSTEM/EXEC SMBC$ACP ''homeacp', SMBC$CLIENTID ''idfile', SMBC$SMBCTL ''homectl'"
$ ELSE
$   DEFINE/SYSTEM/EXEC SMBC$ACP 'homeacp'
$   DEFINE/SYSTEM/EXEC SMBC$CLIENTID 'idfile'
$   DEFINE/SYSTEM/EXEC SMBC$SMBCTL 'homectl'
$ ENDIF
$!
$! 5 the client UUID: made on the first start
$ IF F$SEARCH(idfile) .EQS. ""
$ THEN
$   IF dry
$   THEN
$     WRITE SYS$OUTPUT "  would: make the client UUID in ''idfile' (SMBCTL SHOW CLIENT does it)"
$   ELSE
$     WRITE SYS$OUTPUT "SMBC_STARTUP-I-NEWUUID, no client UUID yet: making one"
$   ENDIF
$ ELSE
$   WRITE SYS$OUTPUT "SMBC_STARTUP-I-UUIDFILE, client UUID file ''idfile' is there"
$ ENDIF
$!
$! 6 the online help: HELP SMBCTL (SMB_HELP_INSTALL.COM is kept in <home> so the boot-time registration needs nothing else)
$ me = F$ENVIRONMENT("PROCEDURE")
$ tooldir = F$PARSE(me,,,"DEVICE") + F$PARSE(me,,,"DIRECTORY")
$ ctldir = F$PARSE(ctlimg,,,"DEVICE") + F$PARSE(ctlimg,,,"DIRECTORY")
$ helpsrc = ctldir + "SMBCTL.HLP"
$ helpproc = home + "SMB_HELP_INSTALL.COM"
$ helpmode = "INSTALL"
$ IF F$SEARCH(helpsrc) .EQS. "" THEN helpmode = "REGISTER"
$ IF F$SEARCH(tooldir + "SMB_HELP_INSTALL.COM") .EQS. "" .AND. F$SEARCH(helpproc) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SMBC_STARTUP-W-NOHELPPROC, SMB_HELP_INSTALL.COM not found: no online help installed"
$ ELSE
$   IF dry
$   THEN
$     WRITE SYS$OUTPUT "  would: COPY ''tooldir'SMB_HELP_INSTALL.COM ''helpproc'  and  @''helpproc' ''helpmode' ''helpsrc' DRYRUN"
$   ELSE
$     IF .NOT. boot .AND. F$SEARCH(tooldir + "SMB_HELP_INSTALL.COM") .NES. "" THEN COPY/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'tooldir'SMB_HELP_INSTALL.COM 'helpproc'
$     @'helpproc' 'helpmode' 'helpsrc'
$   ENDIF
$ ENDIF
$!
$! 7 SMBCTL in the system command table: every login and batch job has the command (nothing to do when it is there already)
$ tblproc = home + "SMBCTL_DCLTABLES.COM"
$ tblsrc = tooldir + "SMBCTL_DCLTABLES.COM"
$ IF F$SEARCH(tblsrc) .EQS. "" .AND. F$SEARCH(tblproc) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SMBC_STARTUP-W-NOTABLES, SMBCTL_DCLTABLES.COM not found: SMBCTL is not added to the system command table"
$ ELSE
$   IF dry
$   THEN
$     WRITE SYS$OUTPUT "  would: COPY ''tblsrc' ''tblproc'  and  @''tblproc' ''homecld'"
$   ELSE
$     IF .NOT. boot .AND. F$SEARCH(tblsrc) .NES. "" THEN COPY/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'tblsrc' 'tblproc'
$     IF F$SEARCH(homecld) .NES. "" THEN @'tblproc' 'homecld'
$   ENDIF
$ ENDIF
$!
$ IF .NOT. dry
$ THEN
$   SMBCTL_RUN := $'homectl'
$   SMBCTL_RUN SHOW CLIENT
$   IF F$SEARCH(idfile) .NES. "" THEN SET FILE/PROTECTION=(S:RWED,O:RWED,G:R,W:R) 'idfile'
$   WRITE SYS$OUTPUT ""
$   WRITE SYS$OUTPUT "SMB client file system started. SMBCTL is a system command from the next login; for now:  $ @''homelogin'"
$   WRITE SYS$OUTPUT "Mount:  $ SMBCTL MOUNT \\server\share user ""password""   (or ""//server/share"")      Dismount:  $ DISMOUNT SMAn:"
$ ENDIF
$ EXIT 1
