#ifndef VIRM_MBEDTLS_ALL_H
#define VIRM_MBEDTLS_ALL_H

#ifndef MBEDTLS_CONFIG_FILE
#define MBEDTLS_CONFIG_FILE <mbedtls_config.h>
#endif

#include "mbedtls/build_info.h"
#include "mbedtls/platform.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "mbedtls/net_sockets.h"
#include "psa/crypto.h"

#endif /* VIRM_MBEDTLS_ALL_H */
