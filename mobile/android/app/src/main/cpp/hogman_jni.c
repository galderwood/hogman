#include <jni.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "libhogman.h"

#define HOGMAN_STATE_KEY_LEN 32
/* Cap raw UTF-8 byte inputs well above Go's 64 KiB PEM cap to prevent OOM allocation. */
#define HOGMAN_MAX_UTF8_BYTES (128 * 1024)

static JavaVM *g_jvm = NULL;
static pthread_key_t g_detach_key;
static int g_detach_key_ready = 0;

typedef struct {
    jobject target;
    jmethodID protect_mid;
    jmethodID reconfig_mid;
    int active;
} hogman_cb_state_t;

/*
 * Lock order: g_lifecycle_mu (outer) -> g_cb_mu (inner).
 * Callbacks invoked from Go goroutines only acquire g_cb_mu.
 */
static pthread_mutex_t g_lifecycle_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_cb_mu = PTHREAD_MUTEX_INITIALIZER;
static hogman_cb_state_t g_cb = { NULL, NULL, NULL, 0 };

static void secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

/*
 * Return raw UTF-8 bytes as jbyteArray instead of JNI NewStringUTF so standard
 * 4-byte UTF-8 sequences (e.g. emoji in error messages) never trigger ART
 * CheckJNI Modified-UTF-8 aborts.
 */
static jbyteArray make_utf8_bytes(JNIEnv *env, const char *utf8) {
    if (utf8 == NULL) {
        utf8 = "{\"ok\":false,\"error\":\"null native response\"}";
    }
    size_t len = strlen(utf8);
    jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
    if (arr == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        return NULL;
    }
    if (len > 0) {
        (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)utf8);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            (*env)->DeleteLocalRef(env, arr);
            return NULL;
        }
    }
    return arr;
}

static jbyteArray take_go_json_bytes(JNIEnv *env, char *raw) {
    if (raw == NULL) {
        return make_utf8_bytes(env, "{\"ok\":false,\"error\":\"null native response\"}");
    }
    jbyteArray out = make_utf8_bytes(env, raw);
    hogman_free(raw);
    return out;
}

static int copy_state_key(JNIEnv *env, jbyteArray arr, uint8_t out[HOGMAN_STATE_KEY_LEN]) {
    if (arr == NULL) {
        return 0;
    }
    jsize n = (*env)->GetArrayLength(env, arr);
    if (n != HOGMAN_STATE_KEY_LEN) {
        return 0;
    }
    (*env)->GetByteArrayRegion(env, arr, 0, HOGMAN_STATE_KEY_LEN, (jbyte *)out);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        secure_zero(out, HOGMAN_STATE_KEY_LEN);
        return 0;
    }
    return 1;
}

/*
 * Copies a standard UTF-8 jbyteArray into a NUL-terminated C buffer (avoiding
 * JNI GetStringUTFChars Modified-UTF-8 corruption on 4-byte Unicode). Rejects
 * oversized arrays and embedded NUL bytes rather than truncating.
 */
static int copy_utf8_cstr(JNIEnv *env, jbyteArray arr, char **out_buf, size_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;
    if (arr == NULL) {
        char *empty = (char *)malloc(1);
        if (empty == NULL) {
            return 0;
        }
        empty[0] = '\0';
        *out_buf = empty;
        *out_len = 0;
        return 1;
    }
    jsize n = (*env)->GetArrayLength(env, arr);
    if (n < 0 || (size_t)n > HOGMAN_MAX_UTF8_BYTES) {
        return 0;
    }
    size_t len = (size_t)n;
    char *buf = (char *)malloc(len + 1);
    if (buf == NULL) {
        return 0;
    }
    if (len > 0) {
        (*env)->GetByteArrayRegion(env, arr, 0, n, (jbyte *)buf);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            secure_zero(buf, len);
            free(buf);
            return 0;
        }
        if (memchr(buf, '\0', len) != NULL) {
            secure_zero(buf, len);
            free(buf);
            return 0;
        }
    }
    buf[len] = '\0';
    *out_buf = buf;
    *out_len = len;
    return 1;
}

static void free_utf8_cstr(char *buf, size_t len, int zero) {
    if (buf == NULL) {
        return;
    }
    if (zero && len > 0) {
        secure_zero(buf, len);
    }
    free(buf);
}

static void detach_thread_destructor(void *arg) {
    (void)arg;
    if (g_jvm != NULL) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
}

/*
 * Attaches the current Go OS thread to the JVM on demand. When g_detach_key_ready
 * is set, the thread stays attached for its lifetime and detaches automatically
 * on OS thread exit via pthread_key_create, avoiding per-protect(fd) ART churn.
 */
static JNIEnv *attach_thread(int *detach_after_call) {
    *detach_after_call = 0;
    if (g_jvm == NULL) {
        return NULL;
    }
    JNIEnv *env = NULL;
    jint rc = (*g_jvm)->GetEnv(g_jvm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_OK) {
        return env;
    }
    if (rc == JNI_EDETACHED) {
        if ((*g_jvm)->AttachCurrentThread(g_jvm, &env, NULL) == JNI_OK) {
            if (g_detach_key_ready && pthread_setspecific(g_detach_key, (void *)1) == 0) {
                *detach_after_call = 0;
            } else {
                *detach_after_call = 1;
            }
            return env;
        }
    }
    return NULL;
}

static void detach_if_needed(int detach_after_call) {
    if (detach_after_call && g_jvm != NULL) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
}

static void clear_callback_state_locked(JNIEnv *env) {
    g_cb.active = 0;
    if (g_cb.target != NULL && env != NULL) {
        (*env)->DeleteGlobalRef(env, g_cb.target);
    }
    g_cb.target = NULL;
    g_cb.protect_mid = NULL;
    g_cb.reconfig_mid = NULL;
}

static int jni_protect_cb(int fd, void *user_data) {
    (void)user_data;
    int detach_after_call = 0;
    JNIEnv *env = attach_thread(&detach_after_call);
    if (env == NULL) {
        return -1;
    }

    jobject local_target = NULL;
    jmethodID mid = NULL;
    pthread_mutex_lock(&g_cb_mu);
    if (g_cb.active && g_cb.target != NULL && g_cb.protect_mid != NULL) {
        local_target = (*env)->NewLocalRef(env, g_cb.target);
        mid = g_cb.protect_mid;
    }
    pthread_mutex_unlock(&g_cb_mu);

    int rc = -1;
    if (local_target != NULL && mid != NULL) {
        rc = (int)(*env)->CallIntMethod(env, local_target, mid, (jint)fd);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            rc = -1;
        }
        (*env)->DeleteLocalRef(env, local_target);
    }

    detach_if_needed(detach_after_call);
    return rc;
}

static int jni_reconfig_cb(const char *reconfig_json, void *user_data) {
    (void)user_data;
    int detach_after_call = 0;
    JNIEnv *env = attach_thread(&detach_after_call);
    if (env == NULL) {
        return -2;
    }

    jobject local_target = NULL;
    jmethodID mid = NULL;
    pthread_mutex_lock(&g_cb_mu);
    if (g_cb.active && g_cb.target != NULL && g_cb.reconfig_mid != NULL) {
        local_target = (*env)->NewLocalRef(env, g_cb.target);
        mid = g_cb.reconfig_mid;
    }
    pthread_mutex_unlock(&g_cb_mu);

    int rc = -2;
    if (local_target != NULL && mid != NULL) {
        jbyteArray jbytes = make_utf8_bytes(env, reconfig_json != NULL ? reconfig_json : "{}");
        if (jbytes != NULL) {
            rc = (int)(*env)->CallIntMethod(env, local_target, mid, jbytes);
            if ((*env)->ExceptionCheck(env)) {
                (*env)->ExceptionClear(env);
                rc = -2;
            }
            (*env)->DeleteLocalRef(env, jbytes);
        }
        (*env)->DeleteLocalRef(env, local_target);
    }

    detach_if_needed(detach_after_call);
    return rc;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_jvm = vm;
    if (pthread_key_create(&g_detach_key, detach_thread_destructor) == 0) {
        g_detach_key_ready = 1;
    }
    return JNI_VERSION_1_6;
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeParseLink(
    JNIEnv *env, jclass clazz, jbyteArray rawLinkUtf8) {
    (void)clazz;
    char *c_link = NULL;
    size_t len_link = 0;
    if (!copy_utf8_cstr(env, rawLinkUtf8, &c_link, &len_link)) {
        return make_utf8_bytes(env, "{\"ok\":false,\"error\":\"invalid link string\"}");
    }
    char *res = hogman_parse_link(c_link);
    free_utf8_cstr(c_link, len_link, 1);
    return take_go_json_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeJoin(
    JNIEnv *env,
    jclass clazz,
    jbyteArray dataDirUtf8,
    jbyteArray stateKey,
    jbyteArray rawLinkUtf8,
    jbyteArray handleUtf8,
    jbyteArray deviceNameUtf8,
    jbyteArray controlCAPEMUtf8) {
    (void)clazz;
    uint8_t key_buf[HOGMAN_STATE_KEY_LEN];
    if (!copy_state_key(env, stateKey, key_buf)) {
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"state_key must be exactly 32 bytes\"}");
    }

    char *c_dir = NULL, *c_link = NULL, *c_handle = NULL, *c_dev = NULL, *c_ca = NULL;
    size_t len_dir = 0, len_link = 0, len_handle = 0, len_dev = 0, len_ca = 0;
    if (!copy_utf8_cstr(env, dataDirUtf8, &c_dir, &len_dir) ||
        !copy_utf8_cstr(env, rawLinkUtf8, &c_link, &len_link) ||
        !copy_utf8_cstr(env, handleUtf8, &c_handle, &len_handle) ||
        !copy_utf8_cstr(env, deviceNameUtf8, &c_dev, &len_dev) ||
        !copy_utf8_cstr(env, controlCAPEMUtf8, &c_ca, &len_ca)) {
        secure_zero(key_buf, sizeof(key_buf));
        free_utf8_cstr(c_dir, len_dir, 0);
        free_utf8_cstr(c_link, len_link, 1);
        free_utf8_cstr(c_handle, len_handle, 0);
        free_utf8_cstr(c_dev, len_dev, 0);
        free_utf8_cstr(c_ca, len_ca, 0);
        return make_utf8_bytes(env, "{\"ok\":false,\"error\":\"failed to decode join arguments\"}");
    }

    char *res = hogman_join(
        c_dir,
        key_buf,
        HOGMAN_STATE_KEY_LEN,
        c_link,
        c_handle,
        c_dev,
        c_ca);

    secure_zero(key_buf, sizeof(key_buf));
    free_utf8_cstr(c_dir, len_dir, 0);
    free_utf8_cstr(c_link, len_link, 1);
    free_utf8_cstr(c_handle, len_handle, 0);
    free_utf8_cstr(c_dev, len_dev, 0);
    free_utf8_cstr(c_ca, len_ca, 0);

    return take_go_json_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeListPens(
    JNIEnv *env, jclass clazz, jbyteArray dataDirUtf8) {
    (void)clazz;
    char *c_dir = NULL;
    size_t len_dir = 0;
    if (!copy_utf8_cstr(env, dataDirUtf8, &c_dir, &len_dir)) {
        return make_utf8_bytes(env, "{\"ok\":false,\"error\":\"failed to decode data_dir\"}");
    }
    char *res = hogman_list_pens(c_dir);
    free_utf8_cstr(c_dir, len_dir, 0);
    return take_go_json_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeStartTunnel(
    JNIEnv *env,
    jclass clazz,
    jbyteArray dataDirUtf8,
    jbyteArray stateKey,
    jbyteArray zoneUtf8,
    jint mtu,
    jbyteArray upstreamDNSJSONUtf8,
    jobject callbackTarget) {
    (void)clazz;
    uint8_t key_buf[HOGMAN_STATE_KEY_LEN];
    if (!copy_state_key(env, stateKey, key_buf)) {
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"state_key must be exactly 32 bytes\"}");
    }

    if (callbackTarget == NULL) {
        secure_zero(key_buf, sizeof(key_buf));
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"tunnel callback target is required\"}");
    }

    char *c_dir = NULL, *c_zone = NULL, *c_dns = NULL;
    size_t len_dir = 0, len_zone = 0, len_dns = 0;
    if (!copy_utf8_cstr(env, dataDirUtf8, &c_dir, &len_dir) ||
        !copy_utf8_cstr(env, zoneUtf8, &c_zone, &len_zone) ||
        !copy_utf8_cstr(env, upstreamDNSJSONUtf8, &c_dns, &len_dns)) {
        secure_zero(key_buf, sizeof(key_buf));
        free_utf8_cstr(c_dir, len_dir, 0);
        free_utf8_cstr(c_zone, len_zone, 0);
        free_utf8_cstr(c_dns, len_dns, 0);
        return make_utf8_bytes(env, "{\"ok\":false,\"error\":\"failed to decode tunnel arguments\"}");
    }

    jclass cb_cls = (*env)->GetObjectClass(env, callbackTarget);
    if (cb_cls == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        secure_zero(key_buf, sizeof(key_buf));
        free_utf8_cstr(c_dir, len_dir, 0);
        free_utf8_cstr(c_zone, len_zone, 0);
        free_utf8_cstr(c_dns, len_dns, 0);
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"could not resolve callback class\"}");
    }
    jmethodID protect_mid = (*env)->GetMethodID(env, cb_cls, "protectFd", "(I)I");
    jmethodID reconfig_mid =
        (*env)->GetMethodID(env, cb_cls, "onTunnelReconfig", "([B)I");
    (*env)->DeleteLocalRef(env, cb_cls);
    if (protect_mid == NULL || reconfig_mid == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        secure_zero(key_buf, sizeof(key_buf));
        free_utf8_cstr(c_dir, len_dir, 0);
        free_utf8_cstr(c_zone, len_zone, 0);
        free_utf8_cstr(c_dns, len_dns, 0);
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"callback target missing required methods\"}");
    }

    jobject new_global = (*env)->NewGlobalRef(env, callbackTarget);
    if (new_global == NULL) {
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        secure_zero(key_buf, sizeof(key_buf));
        free_utf8_cstr(c_dir, len_dir, 0);
        free_utf8_cstr(c_zone, len_zone, 0);
        free_utf8_cstr(c_dns, len_dns, 0);
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"failed to allocate callback global ref\"}");
    }

    pthread_mutex_lock(&g_lifecycle_mu);

    // Stop any previous tunnel first so old Go goroutines finish before swapping callback refs.
    char *stopped = hogman_stop_tunnel();
    if (stopped != NULL) {
        hogman_free(stopped);
    }

    pthread_mutex_lock(&g_cb_mu);
    clear_callback_state_locked(env);
    g_cb.target = new_global;
    g_cb.protect_mid = protect_mid;
    g_cb.reconfig_mid = reconfig_mid;
    g_cb.active = 1;
    pthread_mutex_unlock(&g_cb_mu);

    char *res = hogman_start_tunnel(
        c_dir,
        key_buf,
        HOGMAN_STATE_KEY_LEN,
        c_zone,
        (int)mtu,
        c_dns,
        jni_protect_cb,
        jni_reconfig_cb,
        NULL);

    // If start failed synchronously, release the callback GlobalRef right away.
    if (res == NULL || strncmp(res, "{\"ok\":false", 11) == 0) {
        pthread_mutex_lock(&g_cb_mu);
        clear_callback_state_locked(env);
        pthread_mutex_unlock(&g_cb_mu);
    }

    pthread_mutex_unlock(&g_lifecycle_mu);

    secure_zero(key_buf, sizeof(key_buf));
    free_utf8_cstr(c_dir, len_dir, 0);
    free_utf8_cstr(c_zone, len_zone, 0);
    free_utf8_cstr(c_dns, len_dns, 0);

    return take_go_json_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeUpdateNetwork(
    JNIEnv *env, jclass clazz, jbyteArray upstreamDNSJSONUtf8, jboolean linkChanged) {
    (void)clazz;
    char *c_dns = NULL;
    size_t len_dns = 0;
    if (!copy_utf8_cstr(env, upstreamDNSJSONUtf8, &c_dns, &len_dns)) {
        return make_utf8_bytes(env, "{\"ok\":false,\"error\":\"failed to decode upstream DNS\"}");
    }
    char *res = hogman_update_network(c_dns, linkChanged ? 1 : 0);
    free_utf8_cstr(c_dns, len_dns, 0);
    return take_go_json_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeStatus(JNIEnv *env, jclass clazz) {
    (void)clazz;
    char *res = hogman_status();
    return take_go_json_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeStopTunnel(JNIEnv *env, jclass clazz) {
    (void)clazz;
    pthread_mutex_lock(&g_lifecycle_mu);

    pthread_mutex_lock(&g_cb_mu);
    g_cb.active = 0;
    pthread_mutex_unlock(&g_cb_mu);

    char *res = hogman_stop_tunnel();

    pthread_mutex_lock(&g_cb_mu);
    clear_callback_state_locked(env);
    pthread_mutex_unlock(&g_cb_mu);

    pthread_mutex_unlock(&g_lifecycle_mu);
    return take_go_json_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeLeave(
    JNIEnv *env,
    jclass clazz,
    jbyteArray dataDirUtf8,
    jbyteArray stateKey,
    jbyteArray zoneUtf8,
    jboolean force) {
    (void)clazz;
    uint8_t key_buf[HOGMAN_STATE_KEY_LEN];
    if (!copy_state_key(env, stateKey, key_buf)) {
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"state_key must be exactly 32 bytes\"}");
    }

    char *c_dir = NULL, *c_zone = NULL;
    size_t len_dir = 0, len_zone = 0;
    if (!copy_utf8_cstr(env, dataDirUtf8, &c_dir, &len_dir) ||
        !copy_utf8_cstr(env, zoneUtf8, &c_zone, &len_zone)) {
        secure_zero(key_buf, sizeof(key_buf));
        free_utf8_cstr(c_dir, len_dir, 0);
        free_utf8_cstr(c_zone, len_zone, 0);
        return make_utf8_bytes(env, "{\"ok\":false,\"error\":\"failed to decode leave arguments\"}");
    }

    char *res = hogman_leave(
        c_dir,
        key_buf,
        HOGMAN_STATE_KEY_LEN,
        c_zone,
        force ? 1 : 0);

    secure_zero(key_buf, sizeof(key_buf));
    free_utf8_cstr(c_dir, len_dir, 0);
    free_utf8_cstr(c_zone, len_zone, 0);

    return take_go_json_bytes(env, res);
}

JNIEXPORT jbyteArray JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativePenLockCall(
    JNIEnv *env,
    jclass clazz,
    jbyteArray dataDirUtf8,
    jbyteArray stateKey,
    jbyteArray zoneUtf8,
    jbyteArray opUtf8,
    jbyteArray reqJsonUtf8) {
    (void)clazz;
    uint8_t key_buf[HOGMAN_STATE_KEY_LEN];
    if (!copy_state_key(env, stateKey, key_buf)) {
        secure_zero(key_buf, sizeof(key_buf));
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"state_key must be exactly 32 bytes\"}");
    }

    char *c_dir = NULL, *c_zone = NULL, *c_op = NULL, *c_req = NULL;
    size_t len_dir = 0, len_zone = 0, len_op = 0, len_req = 0;
    if (!copy_utf8_cstr(env, dataDirUtf8, &c_dir, &len_dir) ||
        !copy_utf8_cstr(env, zoneUtf8, &c_zone, &len_zone) ||
        !copy_utf8_cstr(env, opUtf8, &c_op, &len_op) ||
        !copy_utf8_cstr(env, reqJsonUtf8, &c_req, &len_req)) {
        secure_zero(key_buf, sizeof(key_buf));
        free_utf8_cstr(c_dir, len_dir, 0);
        free_utf8_cstr(c_zone, len_zone, 0);
        free_utf8_cstr(c_op, len_op, 0);
        free_utf8_cstr(c_req, len_req, 1);
        return make_utf8_bytes(
            env, "{\"ok\":false,\"error\":\"failed to decode pen lock arguments\"}");
    }

    char *res = hogman_pen_lock_call(
        c_dir,
        key_buf,
        HOGMAN_STATE_KEY_LEN,
        c_zone,
        c_op,
        c_req);

    secure_zero(key_buf, sizeof(key_buf));
    free_utf8_cstr(c_dir, len_dir, 0);
    free_utf8_cstr(c_zone, len_zone, 0);
    free_utf8_cstr(c_op, len_op, 0);
    free_utf8_cstr(c_req, len_req, 1);

    return take_go_json_bytes(env, res);
}

JNIEXPORT jboolean JNICALL
Java_network_hogman_mobile_core_HogmanNative_nativeIsDebugBuild(JNIEnv *env, jclass clazz) {
    (void)env;
    (void)clazz;
    return hogman_is_debug_build() != 0 ? JNI_TRUE : JNI_FALSE;
}
