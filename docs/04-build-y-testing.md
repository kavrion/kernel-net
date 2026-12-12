# Cómo probar

Detalle canónico: [`tecnica/06-tests-limites-seguridad.md`](tecnica/06-tests-limites-seguridad.md) §11.

Desde la raíz del workspace:

```bash
cargo test -p kernel-net
cargo check -p kernel-net
```

`tests/` contiene los tests de integración de la pila con un `NetDevice` fake.
Los smokes de red de guest están en `kernel-tests/qemu/net-smoke.py` (UDP echo)
y `kernel-tests/qemu/tcp-smoke.py` (TCP echo), con QEMU user-mode networking y
un dispositivo virtio-net legacy.
