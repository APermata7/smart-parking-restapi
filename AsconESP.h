#ifndef ASCON_ESP_H
#define ASCON_ESP_H

#include <stdint.h>
#include <stddef.h>

int ascon_encrypt_arduino(
    const uint8_t* key,
    const uint8_t* nonce,
    const uint8_t* ad, size_t adlen,
    const uint8_t* plaintext, size_t plen,
    uint8_t* ciphertext
);

#endif
