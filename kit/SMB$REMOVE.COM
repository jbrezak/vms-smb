$! SMB$REMOVE.COM -- PCSI remove command for the SMB kit.
$! Installed to SYS$UPDATE by the kit; PRODUCT runs it on REMOVE.
$!
$! Order matters: the client file system is loaded into the system, so the
$! units come down before the images and the boot block come out.  What
$! stays, by design: the service account TCPIP$SMB, its home
$! SYS$SYSDEVICE:[TCPIP$SMB] with the images, the procedures and the site
$! configuration (USERS.DAT, SHARES.DAT, SEED.HEX -- the share and user
$! registry and the entropy seed are the site's), the log directory and the
$! client UUID file (SYS$MANAGER:SMBC_CLIENTID.DAT).  Delete them by hand if
$! no longer wanted.  The loaded SMBDRIVER cannot be unloaded on V7.3; with
$! no units it is inert until the next reboot.
$! Self-contained: it reads nothing from the product root, which PRODUCT
$! may already have deleted.
$ SET NOON
$ me = "SMB$REMOVE"
$ service = "SMBD"
$ home = "SYS$SYSDEVICE:[TCPIP$SMB]"
$ dcltab = "SYS$COMMON:[SYSLIB]DCLTABLES.EXE"
$ startup = "SYS$MANAGER:SYSTARTUP_VMS.COM"
$ WRITE SYS$OUTPUT "''me': removing the SMB service, verb, help, boot block and client file system"
$ IF .NOT. F$PRIVILEGE("SYSPRV,CMKRNL,OPER,SYSNAM")
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, run under PRODUCT as a system manager with SYSPRV, CMKRNL, OPER and SYSNAM"
$   EXIT 2
$ ENDIF
$!
$! 1. every mounted SMA unit (the units and their ACP processes go away)
$ k = 1
$ dloop:
$ IF k .GT. 99 THEN GOTO ddone
$ d = "SMA''k':"
$ k = k + 1
$ IF .NOT. F$GETDVI(d, "EXISTS") THEN GOTO dloop
$ IF .NOT. F$GETDVI(d, "MNT") THEN GOTO dloop
$ WRITE SYS$OUTPUT "$ DISMOUNT ''d'"
$ DISMOUNT 'd'
$ GOTO dloop
$ ddone:
$!
$! 2. the system logicals (the client's and the server's; harmless when absent)
$! All five are defined /SYSTEM/EXEC (SMBC_STARTUP: DEFINE/SYSTEM/EXEC; the
$! install: DEFINE/SYSTEM/EXECUTIVE_MODE), so a plain DEASSIGN/SYSTEM misses
$! them (measured on qual: %SYSTEM-E-NOLOGNAM); /EXECUTIVE_MODE needs CMKRNL,
$! which PRODUCT's remove runs with.
$ IF F$TRNLNM("SMBC$ACP") .NES. "" THEN DEASSIGN/SYSTEM/EXECUTIVE_MODE SMBC$ACP
$ IF F$TRNLNM("SMBC$CLIENTID") .NES. "" THEN DEASSIGN/SYSTEM/EXECUTIVE_MODE SMBC$CLIENTID
$ IF F$TRNLNM("SMBC$SMBCTL") .NES. "" THEN DEASSIGN/SYSTEM/EXECUTIVE_MODE SMBC$SMBCTL
$ IF F$TRNLNM("SMBD$SHARES") .NES. "" THEN DEASSIGN/SYSTEM/EXECUTIVE_MODE SMBD$SHARES
$ IF F$TRNLNM("SMBD$USERS") .NES. "" THEN DEASSIGN/SYSTEM/EXECUTIVE_MODE SMBD$USERS
$!
$! 3. the privileged SMBCTL image (installed /OPEN: out before the file goes)
$ inst :== $SYS$SYSTEM:INSTALL/COMMAND_MODE
$ IF F$SEARCH("''home'SMBCTL.EXE") .NES. "" THEN inst REMOVE 'home'SMBCTL.EXE
$!
$! 4. the SYSTARTUP_VMS.COM block (marker-delimited strip; the old file is
$! kept and the protection of the original restored -- the SMBC_BOOT_ENABLE
$! pattern)
$ b_begin = "$! BEGIN SMB (SMB$INSTALL.COM)"
$ b_end = "$! END SMB"
$ syfile = F$SEARCH(startup)
$ IF syfile .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "note: ''startup' not found; nothing to strip"
$ ELSE
$   syfile = F$PARSE(syfile,,,"DEVICE") + F$PARSE(syfile,,,"DIRECTORY") + F$PARSE(syfile,,,"NAME") + F$PARSE(syfile,,,"TYPE")
$   prot = F$FILE_ATTRIBUTES(syfile,"PRO")
$   found = 0
$   OPEN/READ xin 'syfile'
$   xrd: READ/END_OF_FILE=xdone xin line
$   IF F$EXTRACT(0,F$LENGTH(b_begin),line) .EQS. b_begin THEN found = 1
$   GOTO xrd
$ xdone:
$   CLOSE xin
$   IF .NOT. found
$   THEN
$     WRITE SYS$OUTPUT "note: ''startup' does not run the SMB block: not changed"
$   ELSE
$     CALL do "COPY/LOG ''syfile' ''syfile'_BEFORE_SMB_REMOVE"
$     OPEN/READ xin 'syfile'
$     OPEN/WRITE xout 'syfile'_TMPSTRIP
$     skip = 0
$   xrd2: READ/END_OF_FILE=xdone2 xin line
$     IF F$EXTRACT(0,F$LENGTH(b_begin),line) .EQS. b_begin THEN skip = 1
$     IF .NOT. skip THEN WRITE xout line
$     IF skip .AND. F$EXTRACT(0,F$LENGTH(b_end),line) .EQS. b_end THEN skip = 0
$     GOTO xrd2
$   xdone2:
$     CLOSE xin
$     CLOSE xout
$     CALL do "RENAME/LOG 'syfile'_TMPSTRIP 'syfile'"
$     IF .NOT. $STATUS
$     THEN
$       WRITE SYS$OUTPUT "%''me'-E-RENAME, ''syfile' was not changed (the stripped file is 'syfile'_TMPSTRIP)"
$     ELSE
$       CALL do "SET FILE/PROTECTION=(''prot') 'syfile'"
$       WRITE SYS$OUTPUT "''me': the SMB block is out of ''syfile' (the old file is ''syfile'_BEFORE_SMB_REMOVE)"
$     ENDIF
$   ENDIF
$ ENDIF
$!
$! 5. the service (the record and the configuration's enable list)
$ WRITE SYS$OUTPUT "$ TCPIP DISABLE SERVICE ''service'"
$ TCPIP DISABLE SERVICE 'service'
$! /NOCONFIRM suppresses the deletion confirmation (measured 2026-12-20 on
$! qual, V7.3 + TCPIP V5.1-15); a service that is not there fails, SET NOON
$! carries on.
$ WRITE SYS$OUTPUT "$ TCPIP SET NOSERVICE ''service' /NOCONFIRM"
$ TCPIP SET NOSERVICE 'service' /NOCONFIRM
$! Take it out of the configuration's enable list only if it is listed:
$! removing an entry that is not there fails with %TCPIP-E-CONFIGERROR /
$! -TCPIP-E-INVPARM / -RMS-E-RNF (measured the same day).  Same comma-padded
$! " NAME," token match as the install side.
$ WRITE SYS$OUTPUT "$ TCPIP SHOW CONFIGURATION ENABLE SERVICE /OUTPUT=...  (is ''service' listed?)"
$ cfgf = "SYS$SCRATCH:SMB$REMOVE.CFG"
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
$   WRITE SYS$OUTPUT "$ TCPIP SET CONFIGURATION ENABLE NOSERVICE ''service'"
$   TCPIP SET CONFIGURATION ENABLE NOSERVICE 'service'
$ ELSE
$   WRITE SYS$OUTPUT "note: ''service' is not enabled in the configuration; nothing to remove"
$ ENDIF
$!
$! 6. the SMBCTL verb and the online help
$ WRITE SYS$OUTPUT "$ SET COMMAND /DELETE=SMBCTL /TABLES=''dcltab' /OUTPUT=''dcltab'"
$ SET COMMAND /DELETE=SMBCTL /TABLES='dcltab' /OUTPUT='dcltab'
$ WRITE SYS$OUTPUT "$ INSTALL REPLACE ''dcltab'"
$ INSTALL REPLACE 'dcltab'
$ IF F$SEARCH("''home'SMB_HELP_INSTALL.COM") .NES. ""
$ THEN
$   WRITE SYS$OUTPUT "$ @''home'SMB_HELP_INSTALL REMOVE"
$   @'home'SMB_HELP_INSTALL REMOVE
$ ELSE
$   WRITE SYS$OUTPUT "note: ''home'SMB_HELP_INSTALL.COM is not there; unregister SYS$HELP:SMBHELP.HLB by hand if it was installed"
$ ENDIF
$!
$ WRITE SYS$OUTPUT "''me': the service, verb, help, boot block and client file system are removed. The account"
$ WRITE SYS$OUTPUT "  TCPIP$SMB, its home ''home' (images, procedures, USERS.DAT, SHARES.DAT, SEED.HEX),"
$ WRITE SYS$OUTPUT "  the log directory and the client UUID file stay; delete them by hand if no longer"
$ WRITE SYS$OUTPUT "  wanted (AUTHORIZE REMOVE TCPIP$SMB; DISMOUNT/DELETE the units; the loaded SMBDRIVER"
$ WRITE SYS$OUTPUT "  goes away at the next reboot)."
$ EXIT 1
$!
$do: SUBROUTINE
$ WRITE SYS$OUTPUT "$ ''P1'"
$ 'P1'
$ EXIT 1
$ENDSUBROUTINE
