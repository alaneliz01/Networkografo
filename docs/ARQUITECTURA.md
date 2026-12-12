# Arquitectura de Networkgrafo

Este documento explica **cómo está construido** Networkgrafo: qué hace cada carpeta y cada archivo, qué librerías y herramientas usa, por qué, y cómo viajan los datos desde que escribes un comando hasta que ves el resultado. La guía de uso (comandos y opciones) está en [DOCUMENTACION.txt](../DOCUMENTACION.txt).

---

## 1. La idea en una frase

Networkgrafo es una **capa inteligente sobre Nmap**: Nmap hace el trabajo de red (escanear, detectar versiones, trazar rutas) y Networkgrafo se encarga de **lo que Nmap no hace**: proteger el alcance autorizado, entender los resultados (reglas, roles de equipos, firewalls, vulnerabilidades), compararlos con el historial, dibujar la red y explicarla en palabras simples (IA y Tux).

---

## 2. Las capas

```mermaid
flowchart TB
    U["ui/ · cómo lo usas<br/>CLI · menú · GUI · banner"]
    R["recon/ · lo que observa<br/>contexto · rutas · firewall · Shodan · ubicación · vulnerabilidades · visibilidad"]
    A["analysis/ · lo que interpreta<br/>reglas · roles · IA · anonimizador"]
    P["reports/ · lo que dibuja<br/>topología: árbol, Mermaid, HTML"]
    C["core/ · la base<br/>alcance · Nmap · archivos y bitácora · preferencias"]
    U --> R
    U --> A
    U --> P
    R --> C
    A --> C
    P --> R
    P --> A
```

**La regla de dependencias:** cada capa solo usa a las de abajo. `core/` no conoce a nadie; `ui/` conoce a todos. Así, si mañana cambias la GUI, nada de la lógica de red se rompe, y si cambias cómo se lee Nmap, la GUI ni se entera.

---

## 3. Las carpetas del proyecto

```text
Networkgrafo/
├── networkgrafo/        EL CÓDIGO (un paquete de Python)
│   ├── core/             La base que todo lo demás usa
│   ├── recon/            Lo que observa la red
│   ├── analysis/         Lo que interpreta los datos
│   ├── reports/          Lo que dibuja la red
│   └── ui/               Cómo lo usa una persona
├── tests/                Pruebas automáticas (pytest) + datos de ejemplo en fixtures/
├── docs/                 Este documento, el banner y un mapa de ejemplo
├── tools/                Utilidades de desarrollo (preparar las imágenes de Tux)
├── install.ps1 / .sh     Instaladores de un paso (Windows / Linux-macOS)
├── nwg.cmd               Lanzador de Windows: .\nwg sin activar el entorno
├── pyproject.toml        La "ficha" del proyecto: nombre, versión, dependencias, comando nwg
├── scope.example.toml    Ejemplo del alcance autorizado
├── README.md             Presentación en inglés para GitHub
└── DOCUMENTACION.txt     Guía de uso en español
```

**¿Por qué tantas carpetas?** Porque cada una responde una pregunta distinta. Cuando algo falla, sabes dónde buscar: ¿Nmap devolvió algo raro? `core/nmap.py`. ¿Un equipo salió con el rol equivocado? `analysis/roles.py`. ¿Tux dijo algo raro? `ui/gui.py`.

---

## 4. Cada archivo, qué hace y por qué existe

### `core/` — la base

| Archivo | Qué hace | Por qué |
| --- | --- | --- |
| `scope.py` | Lee `scope.toml`, resuelve dominios y decide si un objetivo se puede tocar. | Es el freno de seguridad. Resolver el dominio **una vez** y escanear esa IP evita que el DNS lo redirija a otro lado. |
| `nmap.py` | Ejecuta Nmap con salida XML y la convierte en objetos (`Host`, `Port`, `Hop`...). Aquí viven los "perfiles" de escaneo. | El texto normal de Nmap cambia entre versiones; el XML es estable. Todo lo demás trabaja con objetos, no con texto. |
| `output.py` | Guarda resultados (JSON, Markdown, HTML) con fecha en el nombre, escribe la bitácora y limpia el historial. | Un solo lugar decide dónde y cómo se guarda todo. La bitácora es tu evidencia de auditoría. |
| `settings.py` | Guarda tus preferencias (idioma, interruptor de alcance, últimos objetivos) en `~/.networkgrafo/settings.json`. | Para no repetir opciones cada vez. |

### `recon/` — lo que observa

| Archivo | Qué hace | Cómo |
| --- | --- | --- |
| `context.py` | ¿Dónde estoy? IP local, gateway, DNS, IP pública, NAT, CGNAT. | Un socket UDP "conectado" (no envía paquetes) para saber la interfaz; PowerShell en Windows, `ip route` en Linux, `route` en macOS; `api.ipify.org` para la IP pública. |
| `trace.py` | Ruta salto por salto. | Traceroute de Nmap; si no se puede, `tracert`/`traceroute` del sistema, leído en cualquier idioma con expresiones regulares. |
| `firewall.py` | ¿Hay firewall? Veredicto con evidencia. | Combina sondas TCP con su "motivo" (`reason`), TTL de las respuestas, sondas ACK y la ruta. |
| `shodan.py` | ¿Qué ve internet de una IP pública? | InternetDB de Shodan (gratis) o la API con `SHODAN_API_KEY`. Pasivo: no toca al objetivo. |
| `vulns.py` | Vulnerabilidades conocidas por versión, y qué cambió desde el último escaneo. | Script `vulners` de Nmap (manda versiones de software a vulners.com, nunca IPs) + comparación con el escaneo guardado anterior. |
| `geo.py` | ¿Dónde está? Ubicación aproximada y mapa mundial. | Cuatro bases (ipwho.is, ip-api.com, ipinfo.io, ipapi.co) votan país, ciudad, ISP y ASN; tu ubicación sale de `--my-location` (Nominatim/OpenStreetMap o coordenadas), de Windows o de tu IP, y tu salida a internet se muestra aparte si está lejos; dibuja tú, objetivos y la ruta del último trace con Leaflet. Detecta anycast comparando el tiempo de respuesta con la distancia. |
| `visibility.py` | ¿Qué tan visible soy? Puntaje 0–100. | Revisa VPN, proxy, firewall local, servicios escuchando, NAT, IPv6, nombre del equipo, DNS y lo que Shodan ve de tu IP pública. |

### `analysis/` — lo que interpreta

| Archivo | Qué hace | Por qué |
| --- | --- | --- |
| `rules.py` | 22 reglas propias: backdoors, protocolos sin cifrar, bases de datos expuestas... con severidad y corrección. | Exactas, gratis y sin internet. Son la base del reporte; la IA solo complementa. |
| `roles.py` | ¿Qué es cada equipo? firewall, switch, servidor, impresora... | Por fabricante (MAC), tipo de SO que reporta Nmap y servicios abiertos. |
| `ai.py` | Análisis con IA: Ollama (local, gratis) o Claude (de pago, opcional). | La IA prioriza y sugiere siguientes pasos; las reglas ya dieron los hechos. |
| `redact.py` | Cambia IPs, MACs y nombres por etiquetas antes de enviar a Claude, y los restaura en la respuesta. | Para que datos de un cliente no salgan de tu equipo tal cual. |

### `reports/` — lo que dibuja

| Archivo | Qué hace |
| --- | --- |
| `topology.py` | Arma el grafo de la red (tú → gateway → saltos → redes → equipos) y lo dibuja como árbol en la terminal, diagrama Mermaid y página HTML interactiva que funciona sin internet. |

### `ui/` — cómo lo usas

| Archivo | Qué hace |
| --- | --- |
| `cli.py` | Todos los comandos (`nwg map`, `nwg vulns`...), sus opciones, tablas y mensajes. Es la puerta de entrada. |
| `menu.py` | El menú numerado que aparece al correr `nwg` y elegir CLI. |
| `gui.py` | La ventana. Cada botón ejecuta el **mismo comando** `nwg` en segundo plano y muestra su salida; Tux resume el resultado. |
| `banner.py` | El planeta con la lupa y el logo NWG al iniciar. |
| `views.py` | Las pestañas **Topología** y **Mapa** de la GUI, dibujadas en un `Canvas` de Tk (sin navegador). Topología: árbol de arriba hacia abajo, equipos de cada red en cuadrícula, color por rol, clic para detalles, zoom y exportar a PNG. Mapa: proyección Web Mercator, mosaicos Esri teñidos de verde con caché en `~/.networkgrafo/tiles`, ruta por el lado corto del mundo y retícula si no hay internet. |
| `tux_sprite.py` | Tux en pixel art, dibujado con código: sudadera negra y laptop, figuras sobre una cuadrícula de 48×52 con contorno automático, 8 reacciones (idle, scanning, working, drinking, happy, alert, error, judging). Da los cuadros de cada reacción a la GUI, el ícono de la ventana y el SVG/GIF de la documentación. |

---

## 5. Librerías y herramientas

### Dependencias de Python (se instalan con el instalador)

| Librería | Para qué se usa | Dónde |
| --- | --- | --- |
| **typer** | Convierte funciones de Python en comandos con opciones, ayuda (`--help`) y validación. | `ui/cli.py` |
| **rich** | Tablas, colores, paneles, árboles, barras de espera y Markdown en la terminal. | `ui/`, `reports/topology.py` |
| **anthropic** | SDK oficial para hablar con Claude (opcional, de pago). | `analysis/ai.py` |

### Librería estándar de Python (ya viene con Python)

| Módulo | Para qué |
| --- | --- |
| `tkinter` | La ventana de la GUI y las animaciones GIF de Tux. |
| `subprocess` | Ejecutar Nmap, PowerShell, `tracert` y los comandos de la GUI. |
| `xml.etree.ElementTree` | Leer la salida XML de Nmap. |
| `ipaddress` | Validar IPs y redes, saber si son privadas, públicas o de CGNAT. |
| `urllib.request` | Hablar con Ollama, ipify y Shodan sin librerías extra. |
| `tomllib` | Leer `scope.toml`. |
| `json`, `dataclasses`, `pathlib`, `re` | Guardar resultados, estructurar datos, manejar rutas y leer texto. |
| `threading`, `queue` | Que la GUI no se congele mientras corre un escaneo. |

### Solo para desarrollo

| Librería | Para qué |
| --- | --- |
| **pytest** | Las pruebas automáticas (`tests/`). |
| **pillow** | Leer y teñir los mosaicos del mapa (vienen en JPEG), exportar la topología a PNG y generar el GIF de Tux (`tools/export_tux.py`). |

### Programas y servicios externos

| Qué | Para qué | ¿Obligatorio? |
| --- | --- | --- |
| **Nmap** | Todo lo que toca la red: descubrir, escanear, versiones, SO, traceroute, vulners. | Sí, para escanear |
| **Ollama** | IA local y gratuita. | No |
| api.ipify.org | Saber tu IP pública. | No (`--no-public-ip`) |
| Shodan InternetDB / API | Exposición en internet de una IP pública. | No |
| ipwho.is / ip-api.com / ipinfo.io / ipapi.co | Ubicación aproximada de IPs públicas (votan). | Solo para `geo` |
| Nominatim (OpenStreetMap) | Convertir tu ciudad en coordenadas, una vez. | Solo `settings --my-location` con nombre |
| Leaflet + mosaicos Esri Dark Gray | Dibujar el mapa mundial en el navegador. | No (hay mapa sin internet) |
| vulners.com (vía Nmap) | CVEs por versión de software. | Solo para `vulns` |
| API de Claude | Análisis de IA de pago, anonimizado. | No |

---

## 6. Cómo viajan los datos (ejemplo: `nwg vulns 192.168.1.20`)

```mermaid
sequenceDiagram
    participant Tú
    participant CLI as ui/cli.py
    participant Scope as core/scope.py
    participant Nmap as core/nmap.py
    participant Vulns as recon/vulns.py
    participant Rules as analysis/rules.py
    participant Out as core/output.py
    Tú->>CLI: nwg vulns 192.168.1.20
    CLI->>Scope: ¿está autorizado?
    Scope-->>CLI: sí (o error y se detiene)
    CLI->>Out: anota en la bitácora
    CLI->>Nmap: -sV --script vulners
    Nmap-->>CLI: objetos Host/Port con CVEs
    CLI->>Out: guarda vulns-*.json
    CLI->>Vulns: ordena por CVSS y compara con el escaneo anterior
    CLI->>Rules: califica los servicios
    CLI-->>Tú: tablas, cambios desde la última vez y reporte
```

La GUI hace exactamente lo mismo: ejecuta `python -m networkgrafo --no-banner vulns ...` en segundo plano, lee su salida línea por línea y, al terminar, `summarize()` decide qué dice Tux y cómo reacciona.

---

## 7. Decisiones de diseño (y por qué)

- **Las reglas antes que la IA.** Las reglas son exactas y repetibles; la IA puede equivocarse. En un reporte de auditoría pesa más lo verificable.
- **Gratis y local por defecto.** Reglas y Ollama no mandan nada fuera. Claude y Shodan son opcionales.
- **La GUI no duplica lógica.** Corre los mismos comandos que la CLI: si un comando funciona en la terminal, funciona en la ventana.
- **Todo deja rastro.** Cada acción va a `audit-log.jsonl`, incluido si el alcance estaba apagado o qué IA recibió datos.
- **Pocas dependencias.** Solo tres librerías externas; lo demás es la librería estándar. Menos cosas que instalar y que se puedan romper.
- **Probado sin red.** Las pruebas usan salidas guardadas de Nmap (`tests/fixtures/`), así corren en segundos y en cualquier equipo.

---

## 8. Cómo agregar algo nuevo

1. **¿Observa la red?** Va en `recon/`. **¿Interpreta datos?** `analysis/`. **¿Dibuja?** `reports/`.
2. Si usa Nmap, agrega su perfil en `core/nmap.py`.
3. Agrega el comando en `ui/cli.py` (revisa el alcance con `_check_scope`, anota con `log_action`, guarda con `write_json`).
4. Si va en la GUI, agrégalo a `ACTIONS` y `build_command` en `ui/gui.py`, con sus textos en español e inglés.
5. Escribe su prueba en `tests/` y actualiza la documentación.
