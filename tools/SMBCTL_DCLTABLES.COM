$! SMBCTL_DCLTABLES.COM -- puts the SMBCTL verb into the system command table, so every login (and batch job) has it
$! with no login procedure.  Needs SYSPRV and CMKRNL.  Called by the installer and SMBC_STARTUP.COM.
$!   @SMBCTL_DCLTABLES cldfile [DRYRUN]      add or update the verb (nothing to do when this .CLD is already in)
$!   @SMBCTL_DCLTABLES REMOVE   [DRYRUN]     take the verb out again
$! The table as it was before the first change is kept as SYS$COMMON:[SYSLIB]DCLTABLES.EXE_PRE_SMBCTL; the merged .CLD
$! is kept next to it (SMBCTL_DCLTABLES.CLD).  Running processes get the verb at their next login.  The new
$! DCLTABLES.EXE is the one installed at every boot.  A VMS upgrade replaces it: run this again (the next
$! SMBC_STARTUP does).  The verb runs the image the system logical SMBC$SMBCTL names.
$ SET NOON
$ tables = "SYS$COMMON:[SYSLIB]DCLTABLES.EXE"
$ backup = "SYS$COMMON:[SYSLIB]DCLTABLES.EXE_PRE_SMBCTL"
$ stamp = "SYS$COMMON:[SYSLIB]SMBCTL_DCLTABLES.CLD"
$ dry = F$EDIT(P2,"UPCASE") .EQS. "DRYRUN"
$ remove = F$EDIT(P1,"UPCASE") .EQS. "REMOVE"
$ IF .NOT. F$PRIVILEGE("SYSPRV,CMKRNL")
$ THEN
$   WRITE SYS$OUTPUT "SMBCTL_DCLTABLES-F-NOPRIV, SYSPRV and CMKRNL are needed (run as SYSTEM)"
$   EXIT %X10000024
$ ENDIF
$ IF remove THEN GOTO REMOVE
$ IF P1 .EQS. "" .OR. F$SEARCH(P1) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "SMBCTL_DCLTABLES-F-NOCLD, command definition not found: ''P1'"
$   EXIT %X10000002
$ ENDIF
$ IF F$SEARCH(stamp) .EQS. "" THEN GOTO ADD
$ SEARCH/NOOUTPUT 'tables' "SMBC$SMBCTL"
$ IF $SEVERITY .NE. 1 THEN GOTO ADD
$ DIFFERENCES/OUTPUT=NL: 'P1' 'stamp'
$ IF $SEVERITY .NE. 1 THEN GOTO ADD
$ WRITE SYS$OUTPUT "SMBCTL_DCLTABLES-I-CURRENT, SMBCTL is in ''tables'"
$ EXIT 1
$ADD:
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "  would: add SMBCTL to ''tables' (from ''P1') and INSTALL REPLACE it"
$   EXIT 1
$ ENDIF
$ IF F$SEARCH(backup) .EQS. "" THEN COPY/LOG 'tables' 'backup'
$ IF F$SEARCH(backup) .EQS. "" THEN GOTO FAILED
$ SET COMMAND/TABLE='tables'/OUTPUT='tables' 'P1'
$ IF .NOT. $STATUS THEN GOTO FAILED
$ COPY 'P1' 'stamp'
$ GOTO REPLACE
$REMOVE:
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "  would: delete SMBCTL from ''tables' and INSTALL REPLACE it"
$   EXIT 1
$ ENDIF
$ SET COMMAND/TABLE='tables'/OUTPUT='tables'/DELETE=SMBCTL
$ IF .NOT. $STATUS THEN GOTO FAILED
$ IF F$SEARCH(stamp) .NES. "" THEN DELETE 'stamp';*
$REPLACE:
$ INSTALL_ := $SYS$SYSTEM:INSTALL/COMMAND_MODE
$ INSTALL_ REPLACE SYS$LIBRARY:DCLTABLES.EXE
$ IF .NOT. $STATUS THEN GOTO FAILED
$ PURGE/KEEP=3 'tables'
$ WRITE SYS$OUTPUT "SMBCTL_DCLTABLES-I-DONE, system command table updated (new logins see it)"
$ EXIT 1
$FAILED:
$ WRITE SYS$OUTPUT "SMBCTL_DCLTABLES-E-FAILED, the system command table was not updated"
$ EXIT %X10000002
