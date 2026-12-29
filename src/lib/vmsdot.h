/* Names that begin with a dot, on a VMS (ODS-2) volume (docs/smbd.md "Names that begin with a dot").
 * ODS-2 has no empty name part, so ".profile" cannot be stored as it is. The VMS backend (fsb_vms.c) stores it as "$PROFILE" and
 * shows a stored name that begins with "$" as ".profile". Specific to VMS: the host backend keeps every name. */
#ifndef VMSDOT_H
#define VMSDOT_H
#include "smbcore.h"

/* One upper-case component from the wire -> the component to look up or create. A name that begins with "." (but not "._", the macOS
 * AppleDouble files, and not "." or "..") gets "$" for that dot, and "$" for every other dot but the last (the last separates the type):
 * ".Xresources" -> "$XRESOURCES", ".foo.txt" -> "$FOO.TXT", "..x.abc" -> "$$X.ABC" (rsync's temporary names ".name.RANDOM"). Any other name is
 * copied unchanged. cap includes the NUL; returns 1 if the name was changed, 0 if not, -1 if it does not fit. */
int vmsdot_in PROTO((const char *, char *, unsigned));

/* One stored name -> the name the client sees: a leading "$" becomes ".". The caller lower-cases. Returns the same string for
 * a name that does not begin with "$". */
void vmsdot_out PROTO((char *));
#endif
