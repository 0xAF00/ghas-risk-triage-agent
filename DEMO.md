# Guion de la demo (7–8 minutos)

1. **El problema (30 s).** GHAS prioriza por severidad. Arriba: 18 alertas se vuelven 16 hallazgos
   (MDASH y CodeQL reportan la misma SQLi; la misma cripto débil aparece en dos repos de pagos).
2. **El gráfico antes/después (1 min).** Círculo vacío = prioridad por severidad; punto = prioridad del agente.
   6 suben, 3 bajan. Ninguna baja sin evidencia.
3. **Expediente CQ-101 (2 min).** SQLi en pagos-api. El WAF está en bloqueo y probado, pero existe una ruta
   east-west sin NetworkPolicy: el atacante del debate la usa y el juez niega el crédito. Sigue en P1.
   Comparar con CQ-102: mismo control, ruta única, crédito concedido → P2.
4. **Simulador (2 min).**
   - Marcar *Aplicar NetworkPolicy en APP-PAGOS* → CQ-101 y CQ-104 bajan a P2. "Esto es lo que vale el control."
   - Marcar *Adelantar 90 días* → la evidencia de despliegue envejece y los créditos se pierden.
     "Un control que nadie vuelve a probar deja de contar."
   - Subir `samples/nueva-alerta-onboarding.sarif` → llegan una SQLi (P2 por el WAF probado) y un SSRF (P1, sin control).
4b. **Webhook en vivo (1 min).** Crear una alerta en el repo de laboratorio (o enviar
   `samples/webhook-code-scanning.json` firmado, ver `docs/mvp-azure.md`) → pulsar *Alertas recibidas por webhook*:
   el SSRF llega como P1 con su sustento. Mostrar `/api/webhook/feed` y el append blob de auditoría con su hash.
   "Firmado, sin claves, y cada decisión queda en WORM."
5. **Qué arreglar primero (30 s).** Acciones que desbloquean más créditos: insumo directo para el backlog purple.
6. **Modo sombra (1 min).** 81% de coincidencia exacta, 0 bajadas incorrectas en P1/P2. Los 3 desacuerdos
   están clasificados: 2 son huecos del KB, 1 es una regla a mejorar. Por eso el piloto empieza en sombra.
7. **Cierre.** Pedir: 1–2 apps piloto, acceso de solo lectura a GHAS y aprobación de Riesgos para el uso de LLM.
