#ifndef PARAMS_H
#define PARAMS_H

#include <stdint.h>

#define LIMBS 8

typedef struct ui { uint64_t c[LIMBS]; } ui;
typedef struct fp { uint64_t c[LIMBS]; } fp;
typedef struct proj { struct fp x, z; } proj;

#define NUM_PRIMES 6
#define MAX_EXPONENT 5

static const unsigned primes[NUM_PRIMES] = {
    3, 5, 7, 11, 13, 37,
};

#include "constants.h"

#endif
