// object.c — Content-addressable object store

#include "pes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <openssl/evp.h>

// ─── Two's Complement Hex Conversion ──────────────────────────────────────

// Convert binary hash to hex string
void hash_to_hex(const ObjectID *id, char *hex_out) {
    for (int i = 0; i < HASH_SIZE; i++) {
        sprintf(hex_out + i * 2, "%02x", id->hash[i]);
    }
    hex_out[HASH_HEX_SIZE] = '\0';
}

// Convert hex string to binary hash
int hex_to_hash(const char *hex, ObjectID *id_out) {
    if (strlen(hex) < HASH_HEX_SIZE) return -1;
    for (int i = 0; i < HASH_SIZE; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) return -1;
        id_out->hash[i] = (uint8_t)byte;
    }
    return 0;
}

// Forward declarations for Phase 1
void compute_hash(const void *data, size_t len, ObjectID *id_out);
void object_path(const ObjectID *id, char *path_out, size_t path_size);
int object_exists(const ObjectID *id);
int object_write(ObjectType type, const void *data, size_t len, ObjectID *id_out);
int object_read(const ObjectID *id, ObjectType *type_out, void **data_out, size_t *len_out);

void compute_hash(const void *data, size_t len, ObjectID *id_out) {
    unsigned int hash_len;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, id_out->hash, &hash_len);
    EVP_MD_CTX_free(ctx);
}

void object_path(const ObjectID *id, char *path_out, size_t path_size) {
    char hex[HASH_HEX_SIZE + 1];
    hash_to_hex(id, hex);
    snprintf(path_out, path_size, "%s/%.2s/%s", OBJECTS_DIR, hex, hex + 2);
}

int object_exists(const ObjectID *id) {
    char path[512];
    object_path(id, path, sizeof(path));
    return access(path, F_OK) == 0;
}

static const char *object_type_name(ObjectType type) {
    switch (type) {
        case OBJ_BLOB:   return "blob";
        case OBJ_TREE:   return "tree";
        case OBJ_COMMIT: return "commit";
        default:         return NULL;
    }
}

static int write_full(int fd, const void *buf, size_t len) {
    const uint8_t *ptr = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t written = write(fd, ptr, len);
        if (written < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        ptr += (size_t)written;
        len -= (size_t)written;
    }
    return 0;
}

int object_read(const ObjectID *id, ObjectType *type_out, void **data_out, size_t *len_out) {
    if (!id || !type_out || !data_out || !len_out) return -1;

    char path[512];
    object_path(id, path, sizeof(path));

    FILE *f = fopen(path, "rb");
    if (!f) return -1;

    uint8_t *buffer = NULL;
    size_t buffer_size = 8192;
    size_t buffer_filled = 0;

    while (1) {
        uint8_t *new_buffer = realloc(buffer, buffer_size);
        if (!new_buffer) {
            free(buffer);
            fclose(f);
            return -1;
        }
        buffer = new_buffer;

        size_t nread = fread(buffer + buffer_filled, 1, buffer_size - buffer_filled, f);
        if (nread == 0) break;
        buffer_filled += nread;

        if (buffer_filled == buffer_size) {
            buffer_size *= 2;
        }
    }
    fclose(f);

    char type_name_str[16];
    const uint8_t *space = memchr(buffer, ' ', buffer_filled);
    if (!space) {
        free(buffer);
        return -1;
    }

    size_t type_len = (size_t)(space - buffer);
    if (type_len >= sizeof(type_name_str)) {
        free(buffer);
        return -1;
    }

    memcpy(type_name_str, buffer, type_len);
    type_name_str[type_len] = '\0';

    if (strcmp(type_name_str, "blob") == 0) {
        *type_out = OBJ_BLOB;
    } else if (strcmp(type_name_str, "tree") == 0) {
        *type_out = OBJ_TREE;
    } else if (strcmp(type_name_str, "commit") == 0) {
        *type_out = OBJ_COMMIT;
    } else {
        free(buffer);
        return -1;
    }

    const uint8_t *null_byte = memchr(space + 1, '\0', buffer_filled - (size_t)(space - buffer) - 1);
    if (!null_byte) {
        free(buffer);
        return -1;
    }

    size_t data_start = (size_t)(null_byte - buffer) + 1;
    size_t data_len = buffer_filled - data_start;

    *data_out = malloc(data_len ? data_len : 1);
    if (!*data_out) {
        free(buffer);
        return -1;
    }

    if (data_len > 0) {
        memcpy(*data_out, buffer + data_start, data_len);
    }

    free(buffer);
    *len_out = data_len;
    return 0;
}

int object_write(ObjectType type, const void *data, size_t len, ObjectID *id_out) {
    const char *type_name = object_type_name(type);
    if (!type_name || !id_out) return -1;

    char header[64];
    int header_len = snprintf(header, sizeof(header), "%s %zu", type_name, len);
    if (header_len < 0 || (size_t)header_len + 1 >= sizeof(header)) return -1;
    header_len++;

    size_t object_len = (size_t)header_len + len;
    uint8_t *object = malloc(object_len ? object_len : 1);
    if (!object) return -1;

    memcpy(object, header, (size_t)header_len);
    if (len > 0 && data) memcpy(object + header_len, data, len);

    compute_hash(object, object_len, id_out);
    if (object_exists(id_out)) {
        free(object);
        return 0;
    }

    char path[512];
    object_path(id_out, path, sizeof(path));

    char shard_dir[512];
    snprintf(shard_dir, sizeof(shard_dir), "%s", path);
    char *slash = strrchr(shard_dir, '/');
    if (!slash) {
        free(object);
        return -1;
    }
    *slash = '\0';

    if (mkdir(shard_dir, 0755) != 0 && errno != EEXIST) {
        free(object);
        return -1;
    }

    char tmp_path[640];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", path, (long)getpid());

    int fd = open(tmp_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) {
        free(object);
        return -1;
    }

    if (write_full(fd, object, object_len) != 0 || fsync(fd) != 0) {
        close(fd);
        unlink(tmp_path);
        free(object);
        return -1;
    }

    if (close(fd) != 0) {
        unlink(tmp_path);
        free(object);
        return -1;
    }

    if (rename(tmp_path, path) != 0) {
        unlink(tmp_path);
        free(object);
        return -1;
    }

    int dirfd = open(shard_dir, O_RDONLY | O_DIRECTORY);
    if (dirfd >= 0) {
        fsync(dirfd);
        close(dirfd);
    }

    free(object);
    return 0;
}
