# rosmarops-mediator: reglas del repo

Este repo es RosmarOps Witness: el mediador MCP con testigo, como integración de Home Assistant. Es público y se instala desde HACS como repositorio personalizado (firmado el 14-12). Viene de `qtorb/rosmarops-vigil` (carpeta `mediator/`, rama `cto/mediator`), movido tal cual el 14-12. Las decisiones, los briefs y el estado siguen en vigil. Licencia AGPL-3.0, como el programa. No se publica en la lista por defecto de HACS hasta que Albert lo diga: la beta del 8-01 se instala como repositorio personalizado.

Estas son las reglas de la especificación (qtorb/rosmarops-vigil, `docs/research/2026-12-13-cto-88-rosmarops-home-diseno.md`, §1.2 con los cambios de F3), copiadas literalmente, con las reglas 2 y 7 como las firmó Albert el 14-12 (`docs/research/2026-12-14-firma-mediador-beta.md`). Son invariantes: ningún cambio las incumple, y cambiarlas es decisión de Albert.

1. **Se activa aparte**, con su instalación y su consentimiento. Sin él, nada cambia.
2. **El mediador es el único que tiene la credencial del servidor MCP.** Para Home Assistant, es el token de un usuario propio, «AI agent (via RosmarOps)», no administrador, que no usa nadie más (nombre firmado por Albert el 14-12: en el registro de actividad de Home Assistant tiene que leerse que actuó un agente). El agente no tiene ninguna credencial de Home Assistant (CTO-87 H7).
3. **Cada agente tiene su clave ante el mediador** (§4). El mediador guarda solo su hash, la reconoce en tiempo constante y apunta qué agente fue.
4. **Qué guarda, por mensaje MCP:**
   - la hora;
   - el método;
   - la herramienta;
   - la entidad, la acción y el área nombradas;
   - el resultado (estado y `isError`);
   - el agente;
   - el hash con sal de la autorización y de la sesión;
   - el origen.

   **Nunca** otros argumentos, las respuestas ni el token. Todo encadenado con SHA-256 sobre JSON canónico.
5. **Cuánto tiempo:** la cadena local, 180 días. Se puede exportar para quien la necesite como prueba.
6. **Qué envía al testigo, y nada más:** lo envía la propia caja del mediador, por HTTPS, solo a `app.rosmarops.com`, en formato `witness.v1`. Guarda el recibo firmado de cada envío junto a su cadena. El envío lleva:
   - el identificador aleatorio de la instalación;
   - el número de secuencia;
   - la cabeza (un hash de 64 caracteres);
   - el tipo (`mcp`, `seal` o `start`);
   - la hora del mediador.

   Ni herramientas, ni entidades, ni agentes, ni direcciones. Un latido cada 10 s mientras está en marcha.
7. **Rutas permitidas** (firmado por Albert el 14-12): la única ruta que el mediador reenvía es `/api/mcp/assist`. Lo que el agente pida fuera de la ruta del mediador lo rechaza Home Assistant y queda en el registro de Home Assistant, no en el del mediador. La página pública lo dice.
8. **Falla cerrado:** si el mediador se para, el agente no puede llegar al servidor, porque no tiene ni token ni ruta (CTO-87 H6). Si no puede escribir en la cadena, no reenvía la llamada. El testigo ve el silencio.
9. **Desactivar y borrar:**
   - Desactivar revoca el token del usuario «AI agent (via RosmarOps)» en Home Assistant y las claves de los agentes.
   - «Borrar» quita la cadena local y pide a app.rosmarops.com que borre las cabezas de esa instalación.
10. **Verificable:** la orden `verify` compara la cadena local con las cabezas y los recibos de la app, y comprueba la firma con la clave pública publicada. Dice qué falta, qué no coincide y qué hora da la app.
11. **Límite de intentos:** el mediador limita por su cuenta los intentos con una clave falsa. Lo necesita porque, como integración, Home Assistant no los ve (F4.5). Cifra firmada: 10 credenciales fallidas desde una misma dirección en 10 minutos bloquean los siguientes intentos fallidos de esa dirección hasta que acaba la ventana, con HTTP 429 y `Retry-After`. Una credencial válida siempre pasa.
12. **Integración de Home Assistant (clientes en la nube).** Corre dentro de Home Assistant, con todos los permisos de Home Assistant, y su código es abierto. La página pública lo dice con estas palabras de hecho, y el texto exacto es del advisor.

## Cómo se construye aquí

- **Python, como integración de Home Assistant.** Sin dependencias fuera de Home Assistant core y la librería estándar: `manifest.json` lleva `"requirements": []`. Cualquier dependencia necesita la aprobación de Albert.
- **Módulos puros sin Home Assistant** (`chain.py`, `auth.py`, `limiter.py`, `mcp.py`, `verify.py`, `witness.py`), con tests unitarios en `tests/` (`python3 -m pytest tests`). `verify.py` solo usa la librería estándar, para que cualquiera lo ejecute sobre una copia de la cadena.
- **Textos de cara a las personas:** en inglés, desde un catálogo (`translations/en.json` para Home Assistant, `messages/en.json` para la página de inicio de sesión). El texto final es del advisor; nunca se escribe ni se cambia copy visible sin él.
- **La red:** la integración solo habla con Home Assistant por la dirección local (127.0.0.1) y con `https://app.rosmarops.com` en `witness.v1` (host fijo en `witness.py`, verificación TLS estándar, sin redirecciones). Ninguna otra salida. El envío está encendido (`WITNESS_ENABLED = True` en `const.py`) desde que la parte de la app (BA-135) está en marcha, con la clave `93437f89897da9b9` en `witness_keys.json`; apagarlo o cambiar la clave es un cambio revisado que firma Albert, no un ajuste.
- **Documentación para personas** (Albert, 18-11-2026): todo lo que cambia lo que hace el mediador se documenta en `README.md`, en inglés, en el mismo PR.

## PARA y pregunta a Albert antes de

- añadir una dependencia o un recurso externo;
- enviar cualquier cosa fuera de esta caja que no sea `witness.v1` a `app.rosmarops.com`;
- guardar algo de un mensaje MCP que no esté en la regla 4;
- dar a un agente cualquier credencial de Home Assistant;
- cambiar la cifra del límite de intentos o las retenciones;
- cambiar cualquier regla de arriba.

Cada commit es decisión de Albert: se propone, él dispone.
