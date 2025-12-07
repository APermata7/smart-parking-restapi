#include "AsconESP.h"
#include <string.h>

// ===================== UTIL =====================

static uint64_t U64(const uint8_t* b){
  return ((uint64_t)b[0]<<56) | ((uint64_t)b[1]<<48) |
         ((uint64_t)b[2]<<40) | ((uint64_t)b[3]<<32) |
         ((uint64_t)b[4]<<24) | ((uint64_t)b[5]<<16) |
         ((uint64_t)b[6]<<8)  | ((uint64_t)b[7]);
}

static void U8(uint8_t* out, uint64_t v){
  out[0]=v>>56; out[1]=v>>48; out[2]=v>>40; out[3]=v>>32;
  out[4]=v>>24; out[5]=v>>16; out[6]=v>>8; out[7]=v;
}

#define ROR(x,n) (((x)>>n) | ((x)<<(64-n)))

// ===================== PERMUTATION =====================

static void ascon_permute(uint64_t S[5], int rounds){
  for (int r = 12 - rounds; r < 12; r++) {

    // add round constant
    S[2] ^= (0xf0 - r*0x10 + r);

    // substitution layer
    S[0] ^= S[4]; S[4] ^= S[3]; S[2] ^= S[1];

    uint64_t T[5];
    for (int i=0;i<5;i++)
      T[i] = (~S[i]) & S[(i+1)%5];
    for (int i=0;i<5;i++)
      S[i] ^= T[(i+1)%5];

    S[1] ^= S[0];
    S[0] ^= S[4];
    S[3] ^= S[2];
    S[2] ^= 0xFFFFFFFFFFFFFFFFULL;

    // linear diffusion
    S[0] ^= ROR(S[0],19) ^ ROR(S[0],28);
    S[1] ^= ROR(S[1],61) ^ ROR(S[1],39);
    S[2] ^= ROR(S[2], 1) ^ ROR(S[2], 6);
    S[3] ^= ROR(S[3],10) ^ ROR(S[3],17);
    S[4] ^= ROR(S[4], 7) ^ ROR(S[4],41);
  }
}

// ===================== AEAD ENCRYPT =====================

int ascon_encrypt_arduino(const uint8_t* key, const uint8_t* nonce,
                          const uint8_t* ad, size_t adlen,
                          const uint8_t* plaintext, size_t plen,
                          uint8_t* ciphertext){

  uint64_t S[5] = {0};

  // === Initial state ===
  uint8_t iv[40];
  iv[0] = 128;         // k = 128
  iv[1] = 64;          // rate = 8
  iv[2] = 12;          // a
  iv[3] = 6;           // b
  memset(iv+4,0,16);
  memcpy(iv+20, key, 16);
  memcpy(iv+36, nonce, 16);

  memcpy(S, iv, 40);

  ascon_permute(S, 12);

  uint64_t K0 = U64(key);
  uint64_t K1 = U64(key+8);

  S[0] ^= K0;
  S[1] ^= K1;

  // === Associated Data ===
  if(adlen > 0){
    size_t i=0;
    while(i < adlen){
      uint8_t block[8]={0};
      size_t l = (adlen-i>=8)?8:(adlen-i);
      memcpy(block, ad+i, l);
      if(l<8) block[l] = 0x80;

      S[0] ^= U64(block);
      ascon_permute(S, 6);
      i+=l;
    }
  }
  S[4] ^= 1;

  // === Plaintext ===
  size_t clen = 0;
  size_t i = 0;

  while(i < plen){
    uint8_t block[8]={0};
    size_t l = (plen-i>=8)?8:(plen-i);
    memcpy(block, plaintext+i, l);
    if(l<8) block[l] = 0x80;

    S[0] ^= U64(block);

    uint8_t outb[8];
    U8(outb, S[0]);
    memcpy(ciphertext+clen, outb, l);

    clen += l;

    ascon_permute(S, 6);
    i+=l;
  }

  // === Finalization ===
  S[1] ^= K0;
  S[2] ^= K1;

  ascon_permute(S, 12);

  S[3] ^= K0;
  S[4] ^= K1;

  U8(ciphertext+clen,     S[3]);
  U8(ciphertext+clen+8,   S[4]);
  clen += 16;

  return clen;
}
