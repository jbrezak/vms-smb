/* aes128.c -- AES-128 encryption only (FIPS 197), for AES-CMAC. The S-box and the four 1 KB round tables (SubBytes, ShiftRows and MixColumns of a column in
 * one lookup each) are computed on first use: nothing to mistype, 5 KB of data. Table driven so that signing 64 KB reads is affordable on a VAX (the
 * first byte-oriented version was the cost of an SMB 3 read there). Not constant time: the key protects an integrity tag. */
#include "smbcore.h"

static u8 aes_sbox[256];
static unsigned int aes_te[4][256];                         /* the round tables: te[0][x] = (2s, s, s, 3s) as a little-endian word, the others rotated */
static int aes_sbox_ready;

static unsigned aes_xt(x)
unsigned x;
{
 x<<=1; if(x&0x100) x^=0x11b;
 return x&0xff;
}

static void aes_sbox_init()
{
 unsigned p=1,q=1,x,i;
 aes_sbox[0]=0x63;
 do {
  p=(p^(p<<1)^((p&0x80)?0x11b:0))&0xff;                      /* p := p * 3 */
  q^=(q<<1)&0xff; q^=(q<<2)&0xff; q^=(q<<4)&0xff;            /* q := q / 3 */
  if(q&0x80) q^=0x09;
  q&=0xff;
  x=q; for(i=1;i<=4;i++) x^=((q<<i)|(q>>(8-i)))&0xff;       /* the affine transform */
  aes_sbox[p]=(u8)(x^0x63);
 } while(p!=1);
 {
  unsigned x2,s;
  for(i=0;i<256;i++) {
   s=aes_sbox[i]; x2=aes_xt(s);
   aes_te[0][i]=(unsigned int)x2|((unsigned int)s<<8)|((unsigned int)s<<16)|((unsigned int)(x2^s)<<24);
   aes_te[1][i]=(aes_te[0][i]<<8)|(aes_te[0][i]>>24);
   aes_te[2][i]=(aes_te[0][i]<<16)|(aes_te[0][i]>>16);
   aes_te[3][i]=(aes_te[0][i]<<24)|(aes_te[0][i]>>8);
  }
 }
 aes_sbox_ready=1;
}

void aes128_init(k,key)
struct aes128 *k;
const u8 *key;
{
 unsigned i,rc=1;
 u8 *w;
 if(!aes_sbox_ready) aes_sbox_init();
 w=k->rk; memcpy(w,key,16);
 for(i=16;i<176;i+=4) {
  u8 t[4];
  memcpy(t,w+i-4,4);
  if(i%16==0) {
   u8 s=t[0];
   t[0]=(u8)(aes_sbox[t[1]]^rc); t[1]=aes_sbox[t[2]]; t[2]=aes_sbox[t[3]]; t[3]=aes_sbox[s];
   rc=aes_xt(rc);
  }
  w[i]=w[i-16]^t[0]; w[i+1]=w[i-15]^t[1]; w[i+2]=w[i-14]^t[2]; w[i+3]=w[i-13]^t[3];
 }
 for(i=0;i<44;i++) k->w[i]=(unsigned int)w[4*i]|((unsigned int)w[4*i+1]<<8)|((unsigned int)w[4*i+2]<<16)|((unsigned int)w[4*i+3]<<24);
}

void aes128_encrypt(k,in,out)
const struct aes128 *k;
const u8 *in;
u8 *out;
{
 unsigned int s0,s1,s2,s3,t0,t1,t2,t3;
 const unsigned int *rk=k->w;
 unsigned r;
 s0=((unsigned int)in[0]|((unsigned int)in[1]<<8)|((unsigned int)in[2]<<16)|((unsigned int)in[3]<<24))^rk[0];
 s1=((unsigned int)in[4]|((unsigned int)in[5]<<8)|((unsigned int)in[6]<<16)|((unsigned int)in[7]<<24))^rk[1];
 s2=((unsigned int)in[8]|((unsigned int)in[9]<<8)|((unsigned int)in[10]<<16)|((unsigned int)in[11]<<24))^rk[2];
 s3=((unsigned int)in[12]|((unsigned int)in[13]<<8)|((unsigned int)in[14]<<16)|((unsigned int)in[15]<<24))^rk[3];
 for(r=1;r<10;r++) {
  rk+=4;
  t0=aes_te[0][s0&255]^aes_te[1][(s1>>8)&255]^aes_te[2][(s2>>16)&255]^aes_te[3][(s3>>24)&255]^rk[0];
  t1=aes_te[0][s1&255]^aes_te[1][(s2>>8)&255]^aes_te[2][(s3>>16)&255]^aes_te[3][(s0>>24)&255]^rk[1];
  t2=aes_te[0][s2&255]^aes_te[1][(s3>>8)&255]^aes_te[2][(s0>>16)&255]^aes_te[3][(s1>>24)&255]^rk[2];
  t3=aes_te[0][s3&255]^aes_te[1][(s0>>8)&255]^aes_te[2][(s1>>16)&255]^aes_te[3][(s2>>24)&255]^rk[3];
  s0=t0; s1=t1; s2=t2; s3=t3;
 }
 rk+=4;                                                      /* the last round: SubBytes and ShiftRows only */
 t0=((unsigned int)aes_sbox[s0&255]|((unsigned int)aes_sbox[(s1>>8)&255]<<8)|((unsigned int)aes_sbox[(s2>>16)&255]<<16)|((unsigned int)aes_sbox[(s3>>24)&255]<<24))^rk[0];
 t1=((unsigned int)aes_sbox[s1&255]|((unsigned int)aes_sbox[(s2>>8)&255]<<8)|((unsigned int)aes_sbox[(s3>>16)&255]<<16)|((unsigned int)aes_sbox[(s0>>24)&255]<<24))^rk[1];
 t2=((unsigned int)aes_sbox[s2&255]|((unsigned int)aes_sbox[(s3>>8)&255]<<8)|((unsigned int)aes_sbox[(s0>>16)&255]<<16)|((unsigned int)aes_sbox[(s1>>24)&255]<<24))^rk[2];
 t3=((unsigned int)aes_sbox[s3&255]|((unsigned int)aes_sbox[(s0>>8)&255]<<8)|((unsigned int)aes_sbox[(s1>>16)&255]<<16)|((unsigned int)aes_sbox[(s2>>24)&255]<<24))^rk[3];
 out[0]=(u8)t0; out[1]=(u8)(t0>>8); out[2]=(u8)(t0>>16); out[3]=(u8)(t0>>24);
 out[4]=(u8)t1; out[5]=(u8)(t1>>8); out[6]=(u8)(t1>>16); out[7]=(u8)(t1>>24);
 out[8]=(u8)t2; out[9]=(u8)(t2>>8); out[10]=(u8)(t2>>16); out[11]=(u8)(t2>>24);
 out[12]=(u8)t3; out[13]=(u8)(t3>>8); out[14]=(u8)(t3>>16); out[15]=(u8)(t3>>24);
 s0=s1=s2=s3=t0=t1=t2=t3=0;
}
