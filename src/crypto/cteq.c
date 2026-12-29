/* cteq.c -- comparison of secrets (signatures, hashes) that does not stop at the first difference. */
#include "smbcore.h"

int constant_equal(a,b,n)
const u8 *a,*b;
unsigned n;
{
 volatile unsigned diff;
 diff=0;
 while(n--) diff|=*a++ ^ *b++;
 return diff==0;
}

