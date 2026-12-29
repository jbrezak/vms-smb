$! SMB_HELP_INSTALL.COM -- install, register or remove the SMBCTL online help (HELP SMBCTL).
$!
$! The help is a product library of its own, SYS$HELP:SMBHELP.HLB, built from src/ctl/SMBCTL.HLP and registered as an
$! auxiliary help library (the system logical HLP$LIBRARY, HLP$LIBRARY_1, ... : HELP searches HELPLIB.HLB and then these).
$! HELPLIB.HLB is not touched. Background and the measurements on V7.3: the vms-help-file skill, docs/smbd.md section 5.
$!
$!   @SMB_HELP_INSTALL  [INSTALL|REGISTER|REMOVE]  [source]  [DRYRUN]
$!      INSTALL    (default) build SMBHELP.HLB from <source>, copy it to SYS$HELP: (a new version; the previous one is kept
$!                 for a rollback), register it, and check that HELP SMBCTL answers.
$!      REGISTER   only register the library already in SYS$HELP: (what the startup procedures run at every boot: system
$!                 logicals are lost on reboot). Does nothing when it is registered.
$!      REMOVE     unregister, keep the remaining libraries consecutive (a gap would hide every later library), delete
$!                 SYS$HELP:SMBHELP.HLB.
$!      source     the help source for INSTALL (default: SMBCTL.HLP next to this procedure, else DUA0:[SMB.SRC]).
$!      DRYRUN     print what would be done and change nothing (it may stand in any parameter place).
$!
$! Registration never overwrites another product's HLP$LIBRARY[_n]: it takes the first free name after the consecutive
$! run, and finds its own entry when it is there already (running it again changes nothing).
$! Needs SYSNAM, CMEXEC (system logicals in executive mode) and SYSPRV (SYS$HELP:). Run as SYSTEM.
$!
$ SET NOON
$ me = "SMB_HELP_INSTALL"
$ lib = "SYS$HELP:SMBHELP.HLB"
$ mode = "INSTALL"
$ src = ""
$ dry = 0
$ n = 1
$ARGS:
$ IF n .GT. 3 THEN GOTO ARGSDONE
$ a = P'n'
$ u = F$EDIT(a, "UPCASE,TRIM")
$ IF u .EQS. "" THEN GOTO ARGNEXT
$ IF u .EQS. "DRYRUN" THEN dry = 1
$ IF u .EQS. "DRYRUN" THEN GOTO ARGNEXT
$ IF u .EQS. "INSTALL" .OR. u .EQS. "REGISTER" .OR. u .EQS. "REMOVE" THEN mode = u
$ IF u .EQS. "INSTALL" .OR. u .EQS. "REGISTER" .OR. u .EQS. "REMOVE" THEN GOTO ARGNEXT
$ src = a
$ARGNEXT:
$ n = n + 1
$ GOTO ARGS
$ARGSDONE:
$ IF src .EQS. ""
$ THEN
$   here = F$ENVIRONMENT("PROCEDURE")
$   here = F$PARSE(here,,,"DEVICE") + F$PARSE(here,,,"DIRECTORY")
$   IF F$SEARCH(here + "SMBCTL.HLP") .NES. "" THEN src = here + "SMBCTL.HLP"
$   IF src .EQS. "" THEN src = "DUA0:[SMB.SRC]SMBCTL.HLP"
$ ENDIF
$ IF .NOT. F$PRIVILEGE("SYSNAM,CMEXEC,SYSPRV")
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, SYSNAM, CMEXEC and SYSPRV are needed (run as SYSTEM)"
$   EXIT 2
$ ENDIF
$ dw = ""
$ IF dry THEN dw = " (dry run: nothing is changed)"
$ WRITE SYS$OUTPUT "''me': ''mode'''dw'"
$ IF mode .EQS. "REMOVE" THEN GOTO REMOVE
$ IF mode .EQS. "REGISTER" THEN GOTO REGISTER
$!
$! ---- INSTALL: build the library, copy it ----------------------------------------------------------------------
$ IF F$SEARCH(src) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOSOURCE, ''src' does not exist"
$   EXIT 2
$ ENDIF
$ tmp = "SYS$SCRATCH:SMBHELP_" + F$GETJPI("","PID") + ".HLB"
$ lst = "SYS$SCRATCH:SMBHELP_" + F$GETJPI("","PID") + ".LIS"
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "  would: LIBRARY/HELP/CREATE ''tmp' ''src'"
$   WRITE SYS$OUTPUT "  would: check the module SMBCTL is in it, COPY it to ''lib' (S:RWED,O:RWED,G:RE,W:RE), PURGE/KEEP=2"
$   GOTO REGISTER
$ ENDIF
$ LIBRARY/HELP/CREATE 'tmp' 'src'
$ IF .NOT. $STATUS
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-BUILD, LIBRARY/HELP/CREATE of ''src' failed (is it a text file with VAR/CR records?)"
$   IF F$SEARCH(tmp) .NES. "" THEN DELETE/NOLOG 'tmp';*
$   EXIT 2
$ ENDIF
$ LIBRARY/HELP/LIST='lst' 'tmp'
$ found = 0
$ SEARCH/OUTPUT=NL: 'lst' "SMBCTL"
$ IF $SEVERITY .EQ. 1 THEN found = 1           ! success: a match (no match is an informational NOMATCHES, severity 3)
$ IF F$SEARCH(lst) .NES. "" THEN DELETE/NOLOG 'lst';*
$ IF found .EQ. 0
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOMODULE, the module SMBCTL is not in the library built from ''src'"
$   DELETE/NOLOG 'tmp';*
$   EXIT 2
$ ENDIF
$ COPY/LOG/PROTECTION=(S:RWED,O:RWED,G:RE,W:RE) 'tmp' 'lib'
$ IF .NOT. $STATUS
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-COPY, could not copy the library to ''lib'"
$   DELETE/NOLOG 'tmp';*
$   EXIT 2
$ ENDIF
$ DELETE/NOLOG 'tmp';*
$ PURGE/KEEP=2/NOLOG 'lib'
$!
$! ---- REGISTER: HLP$LIBRARY[_n], the first free name after the consecutive run ------------------------------------
$REGISTER:
$ IF .NOT. dry .AND. F$SEARCH(lib) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOLIB, ''lib' does not exist (INSTALL builds it)"
$   EXIT 2
$ ENDIF
$ k = 0
$SCAN:
$ CALL NAMEOF 'k'
$ t = F$TRNLNM(hn, "LNM$SYSTEM_TABLE")
$ IF t .EQS. "" THEN GOTO FREE
$ IF F$EDIT(t, "UPCASE") .EQS. lib
$ THEN
$   WRITE SYS$OUTPUT "%''me'-I-REGISTERED, ''lib' is registered as ''hn' already"
$   GOTO REGDONE
$ ENDIF
$ k = k + 1
$ GOTO SCAN
$FREE:
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "  would: DEFINE/SYSTEM/EXECUTIVE_MODE ''hn' ''lib'"
$ ELSE
$   DEFINE/SYSTEM/EXECUTIVE_MODE/NOLOG 'hn' 'lib'
$   WRITE SYS$OUTPUT "%''me'-I-REGISTERED, ''lib' registered as ''hn'"
$ ENDIF
$REGDONE:
$ IF dry .OR. mode .EQS. "REGISTER" THEN EXIT 1
$!
$! check what a user sees: the module answers through the registered library
$ out = "SYS$SCRATCH:SMBHELP_" + F$GETJPI("","PID") + ".OUT"
$ DEFINE/USER SYS$OUTPUT 'out'
$ HELP/NOPROMPT SMBCTL
$ ok = 0
$ SEARCH/OUTPUT=NL: 'out' "Additional information available"
$ IF $SEVERITY .EQ. 1 THEN ok = 1
$ IF F$SEARCH(out) .NES. "" THEN DELETE/NOLOG 'out';*
$ IF ok .EQ. 1
$ THEN
$   WRITE SYS$OUTPUT "%''me'-I-HELP, HELP SMBCTL answers"
$   EXIT 1
$ ENDIF
$ WRITE SYS$OUTPUT "%''me'-W-NOHELP, HELP SMBCTL does not answer: check SHOW LOGICAL HLP$LIBRARY* and HELP/LIBRARY=''lib' SMBCTL"
$ EXIT 2
$!
$! ---- REMOVE: unregister, close the gap, delete the library ----------------------------------------------------
$REMOVE:
$ m = -1
$ last = -1
$ k = 0
$RSCAN:
$ CALL NAMEOF 'k'
$ t = F$TRNLNM(hn, "LNM$SYSTEM_TABLE")
$ IF t .EQS. "" THEN GOTO RSCANDONE
$ IF F$EDIT(t, "UPCASE") .EQS. lib THEN m = k
$ last = k
$ k = k + 1
$ GOTO RSCAN
$RSCANDONE:
$ IF m .LT. 0
$ THEN
$   WRITE SYS$OUTPUT "%''me'-I-NOTREGISTERED, ''lib' is not registered"
$ ELSE
$   j = m
$RSHIFT:
$   IF j .GE. last THEN GOTO RSHIFTDONE
$   j1 = j + 1
$   CALL NAMEOF 'j1'
$   hnext = hn
$   CALL NAMEOF 'j'
$   IF F$TRNLNM(hnext, "LNM$SYSTEM_TABLE", 1) .NES. ""
$   THEN
$     WRITE SYS$OUTPUT "%''me'-W-SEARCHLIST, ''hnext' is a search list: not moved; fix the HLP$LIBRARY sequence by hand"
$     EXIT 2
$   ENDIF
$   v = F$TRNLNM(hnext, "LNM$SYSTEM_TABLE")
$   IF dry
$   THEN
$     WRITE SYS$OUTPUT "  would: DEFINE/SYSTEM/EXECUTIVE_MODE ''hn' ''v'"
$   ELSE
$     DEFINE/SYSTEM/EXECUTIVE_MODE/NOLOG 'hn' 'v'
$   ENDIF
$   j = j1
$   GOTO RSHIFT
$RSHIFTDONE:
$   CALL NAMEOF 'last'
$   IF dry
$   THEN
$     WRITE SYS$OUTPUT "  would: DEASSIGN/SYSTEM/EXECUTIVE_MODE ''hn'"
$   ELSE
$     DEASSIGN/SYSTEM/EXECUTIVE_MODE 'hn'
$     WRITE SYS$OUTPUT "%''me'-I-UNREGISTERED, ''lib' unregistered (the HLP$LIBRARY sequence is consecutive)"
$   ENDIF
$ ENDIF
$ IF dry
$ THEN
$   WRITE SYS$OUTPUT "  would: DELETE ''lib';*"
$ ELSE
$   IF F$SEARCH(lib) .NES. "" THEN DELETE/NOLOG 'lib';*
$ ENDIF
$ EXIT 1
$!
$NAMEOF: SUBROUTINE
$ ! P1 = a number; sets the global symbol HN to HLP$LIBRARY (0) or HLP$LIBRARY_n
$ IF P1 .EQ. 0 THEN hn == "HLP$LIBRARY"
$ IF P1 .GT. 0 THEN hn == "HLP$LIBRARY_" + F$STRING(P1)
$ EXIT 1
$ENDSUBROUTINE
