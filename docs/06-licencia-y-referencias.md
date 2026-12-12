# Licencia y referencias

## Documentación

- [`README.md`](README.md): índice y estado.
- [`tecnica.md`](tecnica.md): índice de las páginas técnicas y regla de lectura.
- Páginas técnicas: [`01`](tecnica/01-arquitectura-formatos.md),
  [`02`](tecnica/02-ethernet-arp-ipv4.md), [`03`](tecnica/03-udp-tcp.md),
  [`04`](tecnica/04-stack-dhcp.md),
  [`05`](tecnica/05-sockets-netdev-netlink.md) y
  [`06`](tecnica/06-tests-limites-seguridad.md).
- [`estructura.md`](estructura.md): árbol, responsabilidades y dónde
  añadir un protocolo o un driver.

## Licencia

Doble licencia: GPL-3.0-or-later o comercial Kavrion - X - Xscriptor. Copyright (C) 2026 Kavrion - X - Xscriptor <x@xscriptor.com>. Ver `../LICENSE`, `../LICENSE-GPL-3.0` y `../COMMERCIAL.md`.

## Workspace

Este repositorio forma parte del workspace de kernel. Los crates cruzan a otros
repos con dependencias `path` hermanas (`../kernel-*`); para construir hay que
tener el workspace completo.
