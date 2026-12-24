# Attribution trial helper

`openssl-unbound-send-x86_64-linux-gnu` is the locally compiled fixture
from `openssl-unbound-send.c`. It is outside the installable plugin.

The helper takes a loopback TCP port, establishes that socket, then uses
OpenSSL memory BIOs to call `SSL_write` without binding the TLS object to
the socket. It attempts a four-byte send on the established socket and
prints only its PID, phase, return values, and errno. It contains no
credentials or network destination. The local Archodex agent regression
requires the authenticated binding-failure and SK_MSG drop events and
zero bytes received. For a hosted trial, verify the binary SHA-256 before
running it and use a bounded task and loopback receiver.
