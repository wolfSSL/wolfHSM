# POSIX Examples

These examples are meant for development, debugging and CI, not for production
use.

There are a couple of different ways POSIX can be used for transport.

- tcp
- shm (Shared memory)
- dma (Shared memory pass by offset into DMA area making use of wolfSSL static memory feature)

Each of these methods has its setup function in wh_posix_[server|client]_cfg.c
that contains the unique example configuration for setting each up.

Sub directories contain the server and client logic. wh_posix_server and
wh_posix_client. Selecting which type of transport to use in the client/server
can be done by using the --type flag. i.e `./wh_posix_client.elf --type shm`.

## DMA builds

A build with `DMA=1` only supports `--type dma`, and uses it by default. A DMA
request carries a client address that the server uses as a pointer. With the
dma type, the server's DMA callback treats that address as an offset into the
shared DMA area and rejects anything outside it. Any other type has no DMA
callback, so the server would use the address as a pointer into its own memory,
and any client could read or write anywhere in the server.
