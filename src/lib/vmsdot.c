/* See vmsdot.h. Pure string functions: built on the host and on the VAX. */
#include "vmsdot.h"
#include <string.h>

int
vmsdot_in(in, out, cap)
const char *in;
char *out;
unsigned cap;
{
    unsigned n = (unsigned)strlen(in), i, last = 0;
    if (n >= cap) return -1;
    strcpy(out, in);
    if (in[0] != '.' || n < 2 || in[1] == '_') return 0;
    for (i = 1; i < n && in[i] == '.'; i++) ;
    if (i == n) return 0;                                         /* nothing but dots: "..", never a file name */
    for (i = 1; i < n; i++) if (in[i] == '.') last = i;           /* the last dot after the first stays: it separates the type */
    out[0] = '$';
    for (i = 1; i < n; i++) if (in[i] == '.' && i != last) out[i] = '$';
    return 1;
}

void
vmsdot_out(name)
char *name;
{
    if (name[0] == '$') name[0] = '.';
}
