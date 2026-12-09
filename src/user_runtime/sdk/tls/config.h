#ifndef ELARA_TLS_CONFIG_H
#define ELARA_TLS_CONFIG_H
#define MBEDTLS_CONFIG_VERSION 0x04000000
#define MBEDTLS_VERSION_C
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED
#define MBEDTLS_SSL_TLS1_3_COMPATIBILITY_MODE
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_SSL_ALPN
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_TRUSTED_CERTIFICATE_CALLBACK
/* Freestanding libc headers do not supply a linked inet_pton. Select the
 * provider's original software IPv4/IPv6 parser, including IP SAN matching. */
#define MBEDTLS_TEST_SW_INET_PTON
#define MBEDTLS_X509_RSASSA_PSS_SUPPORT
/* Full incoming TLS record capacity; output fragments remain bounded. */
#define MBEDTLS_SSL_IN_CONTENT_LEN 16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096
/* P1 provider probe only. Certificate time still needs the time adapter. */
#endif
