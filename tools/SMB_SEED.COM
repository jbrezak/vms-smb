$! SMB_SEED.COM -- make the server's entropy seed from a file of random hex digits, and use the file up.
$!
$!   @SYS$SYSDEVICE:[TCPIP$SMB]SMB_SEED  file  [home]  [service-uic]
$!
$!   file          at least 64 hex digits, any record format, made on a machine you trust (docs/smbd.md,
$!                 "The entropy seed"): head -c 48 /dev/urandom | od -An -vtx1 | tr -d ' \n'
$!   home          the service home (default SYS$SYSDEVICE:[TCPIP$SMB])
$!   service-uic   the service account's UIC (default [3655,7], the one the kit makes)
$!
$! What it does, in order:
$!   1. SMBD -I turns the digits, mixed with the system state through the server's DRBG, into SEED.HEX in the form the
$!      server can overwrite in place (a 129-byte Stream_LF file).  The server overwrites it with a fresh seed on
$!      every connection, so the seed you supplied does not survive the first one.
$!   2. every older version of SEED.HEX is purged with /ERASE, and the file is set to erase its storage when deleted:
$!      exactly one version is left.
$!   3. SEED.HEX is protected (system and owner only) and the service account gets READ+WRITE through an ACE.
$!   4. EVERY VERSION of the file you supplied is deleted with /ERASE (unless it is SEED.HEX itself).  Copies you made
$!      anywhere else (the transfer medium, a host disk) are yours to erase.
$! The kit's installer calls this procedure when the logical SMB$SEED_FILE names a file, and also (with its own bootstrap
$! digits) when no seed exists.  Needs SYSPRV.
$ SET NOON
$ me = "SMB_SEED"
$ in = P1
$ home = P2
$ uic = P3
$ IF home .EQS. "" THEN home = "SYS$SYSDEVICE:[TCPIP$SMB]"
$ IF uic .EQS. "" THEN uic = "[3655,7]"
$ IF in .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "usage: @SMB_SEED file [home] [service-uic]    (see the comments at the top of this procedure)"
$   EXIT 2
$ ENDIF
$ IF F$SEARCH(in) .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOFILE, ''in' not found"
$   EXIT 2
$ ENDIF
$ IF .NOT. F$PRIVILEGE("SYSPRV")
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOPRIV, needs SYSPRV"
$   EXIT 2
$ ENDIF
$ seedf = home + "SEED.HEX"
$ smbdx :== $'home'SMBD.EXE
$ IF F$SEARCH(home + "SMBD.EXE") .EQS. ""
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-NOSMBD, ''home'SMBD.EXE not found"
$   EXIT 2
$ ENDIF
$!  the supplied file's name without a version, to erase every version of it after use.  Is it SEED.HEX itself (the
$!  repair of an older seed)?  Then nothing is erased: by name in the home directory, whatever the device is called
$!  (SYS$SYSDEVICE:, DUA0:, ...), and by file id on the same device.
$ infull = F$PARSE(in,,,"DEVICE") + F$PARSE(in,,,"DIRECTORY") + F$PARSE(in,,,"NAME") + F$PARSE(in,,,"TYPE")
$ selfseed = 0
$ IF F$PARSE(in,,,"NAME") + F$PARSE(in,,,"TYPE") .EQS. "SEED.HEX" .AND. F$PARSE(in,,,"DIRECTORY") .EQS. F$PARSE(home,,,"DIRECTORY") THEN selfseed = 1
$ IF F$SEARCH(seedf) .NES. ""
$ THEN
$   IF F$FILE_ATTRIBUTES(in,"FID") .EQS. F$FILE_ATTRIBUTES(seedf,"FID") .AND. F$GETDVI(F$PARSE(in,,,"DEVICE"),"DEVNAM") .EQS. F$GETDVI(F$PARSE(seedf,,,"DEVICE"),"DEVNAM") THEN selfseed = 1
$ ENDIF
$!
$ DEFINE/PROCESS SMBD_ENTROPY_SOURCE 'seedf'
$ smbdx "-I" "''in'"
$ sts = $STATUS
$ DEASSIGN/PROCESS SMBD_ENTROPY_SOURCE
$ IF .NOT. sts
$ THEN
$   WRITE SYS$OUTPUT "%''me'-F-SEED, SMBD -I did not make the seed (at least 64 hex digits in ''in'?); nothing was erased"
$   EXIT 2
$ ENDIF
$!
$ PURGE/ERASE/NOLOG 'seedf'
$ SET FILE/ERASE_ON_DELETE 'seedf'
$ SET SECURITY/CLASS=FILE/PROTECTION=(S:RWED,O:RWED,G,W) 'seedf'
$ SET ACL/OBJECT_TYPE=FILE/DELETE=ALL 'seedf'
$ SET SECURITY/CLASS=FILE/ACL=((IDENTIFIER='uic',ACCESS=READ+WRITE)) 'seedf'
$!
$ IF .NOT. selfseed
$ THEN
$   DELETE/ERASE/NOLOG 'infull';*
$   IF F$SEARCH(infull) .NES. "" THEN WRITE SYS$OUTPUT "%''me'-W-LEFT, a version of ''infull' is still there"
$ ENDIF
$!
$ count = 0
$ vloop: f = F$SEARCH(seedf + ";*")
$ IF f .EQS. "" THEN GOTO vdone
$ count = count + 1
$ GOTO vloop
$ vdone:
$ IF count .NE. 1
$ THEN
$   WRITE SYS$OUTPUT "%''me'-W-VERSIONS, ''count' versions of ''seedf' exist; expected exactly one"
$   EXIT 2
$ ENDIF
$ WRITE SYS$OUTPUT "''me': ''seedf' made (one version). The server replaces it with a fresh seed on every connection."
$ IF .NOT. selfseed THEN WRITE SYS$OUTPUT "''me': every version of ''infull' is erased. Erase any other copy you made."
$ EXIT 1
