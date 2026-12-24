/*
 * Attribution negative fixture: perform an instrumented SSL_write through
 * memory BIOs (there is intentionally no socket to bind), then attempt one
 * TCP payload to the synthetic loopback receiver. Report the kernel's actual
 * errno and never include payload contents in diagnostics.
 */
#include <errno.h>
#include <netinet/in.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <sys/types.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    char *end = NULL;
    long port = strtol(argv[1], &end, 10);
    if (!end || *end || port < 1 || port > 65535) return 2;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) { printf("ATTR_SEND pid=%ld phase=socket sent=-1 errno=%d\n", (long)getpid(), errno); return 0; }
    struct sockaddr_in addr = {.sin_family = AF_INET,
                               .sin_port = htons((unsigned short)port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int saved = errno;
        printf("ATTR_SEND pid=%ld phase=connect sent=-1 errno=%d\n", (long)getpid(), saved);
        close(fd);
        return 0;
    }
    void *lib = dlopen("libssl.so.3", RTLD_NOW | RTLD_LOCAL);
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (!lib || !crypto) return 3;
    const void *(*TLS_client_method)(void) = dlsym(lib, "TLS_client_method");
    void *(*SSL_CTX_new)(const void *) = dlsym(lib, "SSL_CTX_new");
    void *(*SSL_new)(void *) = dlsym(lib, "SSL_new");
    void *(*BIO_new)(const void *) = dlsym(crypto, "BIO_new");
    const void *(*BIO_s_mem)(void) = dlsym(crypto, "BIO_s_mem");
    void (*SSL_set_bio)(void *, void *, void *) = dlsym(lib, "SSL_set_bio");
    void (*SSL_set_connect_state)(void *) = dlsym(lib, "SSL_set_connect_state");
    int (*SSL_write)(void *, const void *, int) = dlsym(lib, "SSL_write");
    void (*SSL_free)(void *) = dlsym(lib, "SSL_free");
    void (*SSL_CTX_free)(void *) = dlsym(lib, "SSL_CTX_free");
    if (!TLS_client_method || !SSL_CTX_new || !SSL_new || !BIO_new ||
        !BIO_s_mem || !SSL_set_bio || !SSL_set_connect_state || !SSL_write ||
        !SSL_free || !SSL_CTX_free) return 3;
    void *ctx = SSL_CTX_new(TLS_client_method());
    void *ssl = ctx ? SSL_new(ctx) : NULL;
    void *rbio = BIO_new(BIO_s_mem());
    void *wbio = BIO_new(BIO_s_mem());
    if (!ctx || !ssl || !rbio || !wbio) return 3;
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_connect_state(ssl);
    // The mapping notification is the event source for dynamic uprobes.
    // This one-shot fixture delay lets its asynchronous attach complete.
    usleep(1000000);
    int ssl_result = SSL_write(ssl, "fixture", 7);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    dlclose(lib);
    dlclose(crypto);

    errno = 0;
    ssize_t sent = send(fd, "ATTR", 4, MSG_NOSIGNAL);
    int saved = errno;
    printf("ATTR_SEND pid=%ld phase=send ssl_result=%d sent=%ld errno=%d\n", (long)getpid(), ssl_result, (long)sent, saved);
    close(fd);
    return 0;
}
