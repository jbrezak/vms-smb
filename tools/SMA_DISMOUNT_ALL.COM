$! SMA_DISMOUNT_ALL.COM -- DISMOUNT every mounted SMB unit (SMA1:..SMA99:); the units and their ACP processes go away. Needs the privileges of DISMOUNT.
$ SET NOON
$ k = 1
$ LOOP:
$ IF k .GT. 99 THEN EXIT
$ d = "SMA''k':"
$ k = k + 1
$ IF .NOT. F$GETDVI(d, "EXISTS") THEN GOTO LOOP
$ IF .NOT. F$GETDVI(d, "MNT") THEN GOTO LOOP
$ DISMOUNT 'd'
$ GOTO LOOP
