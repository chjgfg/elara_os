#include "store.h"
#include "root_store.h"
#include "../platform.h"

static el_u64 be16(const unsigned char *p) {
    return ((el_u64)p[0] << 8) | p[1];
}

static el_u64 be64(const unsigned char *p) {
    el_u64 value = 0;
    for (unsigned i = 0; i < 8; ++i) {
        value = (value << 8) | p[i];
    }
    return value;
}

static int deadline_reached(el_u64 deadline) {
    return deadline != 0 && el_ticks() >= deadline;
}

static el_i64 read_exact(el_tls_root_store *store, void *buffer, el_u64 size) {
    unsigned char *out = (unsigned char *)buffer;
    el_u64 used = 0;
    while (used < size) {
        if (deadline_reached(store->deadline)) return -EL_INTR;
        el_u64 request = size - used;
        if (request > 256) request = 256;
        el_i64 result = el_read((el_u64)store->handle, out + used, request);
        if (result > 0) {
            if ((el_u64)result > size - used) return -EL_INVALID;
            if (store->hash_active && psa_hash_update(&store->hash, out + used,
                                                       (size_t)result) != PSA_SUCCESS) {
                return -EL_INVALID;
            }
            used += (el_u64)result;
            continue;
        }
        if (result == 0) return -EL_INVALID;
        if (result != -EL_AGAIN) return result;
        if (store->deadline != 0) {
            el_u64 now = el_ticks();
            if (now >= store->deadline || el_sleep_until(now + 1) < 0) return -EL_INTR;
        } else {
            el_yield();
        }
    }
    return 0;
}

el_i64 el_tls_root_store_open(el_tls_root_store *store, el_u64 deadline) {
    if (!store || (deadline != 0 && deadline <= el_ticks())) return -EL_INVALID;
    *store = (el_tls_root_store){.handle = -1};
    if (psa_hash_setup(&store->hash, PSA_ALG_SHA_256) != PSA_SUCCESS) return -EL_BUSY;
    store->hash_active = 1;
    el_i64 handle = el_open(EL_TLS_ROOT_STORE_PATH, el_strlen(EL_TLS_ROOT_STORE_PATH),
                            EL_READ | EL_CLOEXEC);
    if (handle < 0) {
        psa_hash_abort(&store->hash);
        store->hash_active = 0;
        return handle;
    }
    el_i64 length = el_length((el_u64)handle);
    if (length < 6 || (el_u64)length > EL_TLS_ROOT_STORE_MAX_BYTES) {
        el_close((el_u64)handle);
        psa_hash_abort(&store->hash);
        store->hash_active = 0;
        return -EL_INVALID;
    }
    store->handle = handle;
    store->deadline = deadline;
    store->length = (el_u64)length;
    unsigned char header[6];
    el_i64 result = read_exact(store, header, sizeof(header));
    if (result < 0 || header[0] != EL_TLS_ROOT_STORE_MAGIC0 ||
        header[1] != EL_TLS_ROOT_STORE_MAGIC1 || header[2] != EL_TLS_ROOT_STORE_MAGIC2 ||
        header[3] != EL_TLS_ROOT_STORE_MAGIC3) {
        el_tls_root_store_close(store);
        return result < 0 ? result : -EL_INVALID;
    }
    store->count = be16(header + 4);
    if (store->count == 0 || store->count > EL_TLS_ROOT_STORE_MAX_ROOTS) {
        el_tls_root_store_close(store);
        return -EL_INVALID;
    }
    store->length -= sizeof(header);
    return 0;
}

el_i64 el_tls_root_store_next(el_tls_root_store *store, el_tls_root_entry *entry,
                              unsigned char *der, el_u64 capacity) {
    if (!store || store->handle < 0 || !entry || !der || !capacity) return -EL_INVALID;
    if (store->index == store->count) return 0;
    unsigned char header[42];
    if (store->length < sizeof(header)) return -EL_INVALID;
    el_i64 result = read_exact(store, header, sizeof(header));
    if (result < 0) return result;
    el_u64 length = be16(header + 40);
    if (!length || length > EL_TLS_ROOT_DER_MAX || length > capacity ||
        length > store->length - sizeof(header)) return -EL_INVALID;
    el_memcpy(entry->sha256, header, 32);
    entry->distrust_after = be64(header + 32);
    entry->der_length = length;
    result = read_exact(store, der, length);
    if (result < 0) return result;
    store->length -= sizeof(header) + length;
    ++store->index;
    if (store->index == store->count) {
        unsigned char digest[32];
        size_t length_out = 0;
        if (store->length != 0 ||
            psa_hash_finish(&store->hash, digest, sizeof(digest), &length_out) != PSA_SUCCESS ||
            length_out != sizeof(digest) || el_memcmp(digest, el_tls_root_store_sha256, sizeof(digest))) {
            psa_hash_abort(&store->hash);
            store->hash_active = 0;
            el_tls_zeroize(digest, sizeof(digest));
            return -EL_INVALID;
        }
        store->hash_active = 0;
        el_tls_zeroize(digest, sizeof(digest));
    }
    return (el_i64)length;
}

el_i64 el_tls_root_store_close(el_tls_root_store *store) {
    if (!store) return -EL_INVALID;
    if (store->handle < 0) return 0;
    if (store->hash_active) {
        psa_hash_abort(&store->hash);
        store->hash_active = 0;
    }
    el_i64 result = el_close((el_u64)store->handle);
    store->handle = -1;
    return result;
}
