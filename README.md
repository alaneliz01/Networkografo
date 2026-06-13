IAnmap: Escáner de Vulnerabilidades con IA Local

IAnmap es una herramienta automatizada para la terminal diseñada para realizar escaneos de seguridad y análisis de vulnerabilidades de forma privada y local. Combina la potencia de Nmap para la recolección de datos y la capacidad de interpretación de Ollama (Dolphin-Mistral) para explicar los riesgos encontrados.
💡 ¿Para qué sirve?

Esta herramienta automatiza dos de las tareas más repetitivas en ciberseguridad:

    Reconocimiento: Identifica qué servicios y versiones de software están expuestos en una IP o dominio.

    Análisis: Interpreta esos datos técnicos crudos y los traduce a un reporte de seguridad entendible, sugiriendo medidas de protección (hardening).

⚙️ ¿Cómo funciona? (Proceso Técnico)

El flujo de trabajo sigue estos cuatro pasos automatizados:

    Resolución de Objetivo: Si ingresas un dominio (ej. google.com), el script usa protocolos de red para traducirlo a una IP.

    Escaneo de Puertos: Ejecuta Nmap en modo "rápido" (demostración) o "completo" (auditoría), detectando servicios y versiones activas.

    Procesamiento IA: Envía los resultados obtenidos por Nmap a un servidor local de Ollama. La IA analiza el texto, identifica versiones obsoletas o servicios vulnerables y redacta recomendaciones.

    Presentación: La herramienta limpia la salida y muestra el reporte final formateado en tu terminal.

📋 Pasos para probar IAnmap
Requisitos Previos (¿Qué necesito tener instalado?)

    Python 3: El lenguaje de programación base.

    Nmap: La herramienta de escaneo de red. Verifica con nmap --version o instálalo Bash: sudo apt install nmap.

    Ollama: El motor de IA local. Verifica que esté activo entrando a http://localhost:11434/ en tu navegador.

Guía Paso a Paso para la Prueba

    Preparación del Entorno: Abre tu terminal en la carpeta del proyecto y activa el entorno virtual:
    Bash: source .venv/bin/activate 

Ejecución: Lanza el script principal:
Bash

python3 IAnmap.py

Realización de la Prueba (Modo Demo):

    Paso A: Selecciona 1 (Escaneo Rápido).

    Paso B: Selecciona 2 (Dirección IP).

    Paso C: Escribe 127.0.0.1 (tu propia computadora).

    Paso D: Observa la animación de carga mientras IAnmap trabaja. Al finalizar, verás el reporte detallado en pantalla.

🗓️ Uso Diario

Para integrar IAnmap en tu flujo de trabajo diario, utiliza este comando de acceso rápido:
Bash

source .venv/bin/activate && python3 IAnmap.py

    Para pruebas rápidas: Usa el "Escaneo Rápido".

    Para auditorías profundas: Usa el "Escaneo Completo" (ten en cuenta que escanear los 65,535 puertos toma tiempo, pero es el método más preciso para encontrar servicios mal configurados).

🛡️ Aviso Legal

IAnmap fue creada exclusivamente con fines educativos y para auditorías en entornos propios. Escanear redes o equipos de terceros sin permiso explícito es ilegal.# IAnmap
