# Próximos pasos

Detalle canónico: [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md)
§12 y [`estructura.md`](estructura.md) «Qué no debe entrar».

1. Retransmisión TCP con RTO/backoff, temporizadores, ventana dinámica y
   reensamblado de segmentos fuera de orden.
2. Mantener/documentar `listen`/`accept` en `kernel` (ya cableados) y cubrir
   renovación DHCP, DNS y `setsockopt` sobre el API no bloqueante de este crate.
3. Checksum UDP de salida y reensamblado de fragmentos IPv4.
4. Aplicación de DHCP al arranque, temporizadores de descubrimiento/renovación
   y DNS; el códec y la máquina de estados ya viven aquí.
5. IPv6 fuera de v1 y netlink con `KOBJECT_UEVENT`/`ROUTE`/`GENERIC` mínimo:
   loopback, rutas, vecinos, hotplug, provider, opciones `SOL_NETLINK`,
   `NETLINK_PKTINFO` y `MSG_PEEK|MSG_TRUNC` ya están; el provider real se
   conecta en `kernel/src/net/route.rs` con rutas derivadas de la configuración
   de arranque, pero falta una tabla FIB mutable y ACK extendido con TLVs.
6. Fuzzing de los parsers ARP/IPv4/TCP/DHCP y del demultiplexado de la pila.
