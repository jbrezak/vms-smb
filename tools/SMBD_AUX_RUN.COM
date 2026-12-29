$! Run procedure for the TCP/IP Services SMB service: one process per connection, started by the
$! auxiliary server under the service account (SET SERVICE /USER_NAME=). Installed by the installer
$! . The identities come from the user mapping file only:
$! SMBD$USERS lists the SMB accounts, their NT hashes and the VMS user each one acts as.
$ home = "SYS$SYSDEVICE:[TCPIP$SMB]"
$ DEFINE/PROCESS SMBD_AUX_SERVICE 1
$ DEFINE/PROCESS SMBD$SHARES 'home'SHARES.DAT
$ DEFINE/PROCESS SMBD$USERS 'home'USERS.DAT
$ DEFINE/PROCESS SMBD_ENTROPY_SOURCE 'home'SEED.HEX
$! SMB2 signing is negotiated: a session is signed when the client asks for it (Windows 11 does), and clients that do not sign
$! work unsigned. To refuse every unsigned session, remove the "!" on the next line.
$! DEFINE/PROCESS SMBD_SIGNING "required"
$! To diagnose a client problem, remove the "!" on the next line: SMBD.LOG then has a line per request (connection by connection).
$! DEFINE/PROCESS SMBD_VERBOSE 1
$! The logs: smbd makes its own SMBD.LOG and SMBD.ERR in SMBD_LOGDIR (a new version each, opened SHARED FOR READING, so a log
$! can be read, TYPEd or SEARCHed while its connection is still open; SYS$OUTPUT as a file would be locked: RMS-E-FLK).
$ DEFINE/PROCESS SMBD_LOGDIR SYS$SYSDEVICE:[TCPIP$SMB.LOG]
$ DEFINE/PROCESS SYS$OUTPUT NL:
$ DEFINE/PROCESS SYS$ERROR NL:
$! Ten versions of each log are kept. NOT by a version limit: a connection that stays open holds its log, and once that is the oldest version no
$! new one can be created (RMS-E-FLK: every new connection dies). PURGE leaves a file that is in use and goes on.
$ SET NOON
$ PURGE/KEEP=9 SYS$SYSDEVICE:[TCPIP$SMB.LOG]SMBD.LOG,SYS$SYSDEVICE:[TCPIP$SMB.LOG]SMBD.ERR
$ SET ON
$ RUN SYS$SYSDEVICE:[TCPIP$SMB]SMBD.EXE
$ EXIT $STATUS
