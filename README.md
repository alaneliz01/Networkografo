# IAnmap

IAnmap es una herramienta de auditoría automatizada desarrollada en Python que realiza escaneos de puertos mediante Nmap y utiliza un modelo de IA local con Ollama para interpretar los resultados y generar recomendaciones de seguridad.

Todo el procesamiento de IA se ejecuta de manera local, por lo que no es necesario enviar información a servicios externos.

---

# Tecnologías utilizadas

- Python 3
- Nmap
- Ollama
- Modelo **Llama 3**
- Rich
- subprocess
- socket
- ipaddress

---

# Funcionamiento

El flujo de trabajo de IAnmap es el siguiente:

1. El usuario introduce una dirección IP o un nombre de dominio.
2. El programa identifica automáticamente si se trata de una IP o un dominio.
3. Si es un dominio, se resuelve a una dirección IP mediante `socket.gethostbyname()`.
4. Se valida que la IP obtenida sea válida utilizando el módulo `ipaddress`.
5. Se ejecuta Nmap mediante `subprocess`.
6. Los resultados del escaneo se envían al modelo Llama 3 ejecutándose en Ollama.
7. La IA analiza la información y genera un reporte con observaciones y recomendaciones.

---

# Lógica de validación de IP

Antes de iniciar el escaneo, la herramienta verifica el objetivo ingresado.

## Detección del tipo de objetivo

Se utiliza una expresión regular para identificar si la entrada tiene el formato de una dirección IPv4.

- Si coincide con el patrón, se considera una IP.
- En caso contrario, se asume que es un dominio.

## Resolución de dominios

Cuando el usuario introduce un dominio, se utiliza:

```python
socket.gethostbyname()
```

para obtener la dirección IP correspondiente.

Si el dominio no puede resolverse, el programa finaliza mostrando un mensaje de error.

## Validación de la dirección IP

Una vez obtenida la IP, se utiliza el módulo estándar de Python:

```python
ipaddress.ip_address()
```

Esta función verifica que la dirección tenga un formato válido.

Si la IP no es válida, se genera una excepción (`ValueError`) que evita continuar con el escaneo.

---

# Ejecución de Nmap

El programa utiliza el módulo `subprocess` para ejecutar comandos de Nmap desde Python.

Esto permite:

- lanzar el proceso desde el programa;
- capturar automáticamente la salida del comando;
- procesar posteriormente la información obtenida;
- enviarla directamente al modelo de IA para su análisis.

---

# Uso de Ollama

El análisis de los resultados se realiza mediante **Ollama** utilizando el modelo **Llama 3**.

Después de finalizar el escaneo de Nmap, la salida generada se envía al modelo, el cual produce un reporte que incluye:

- descripción de los servicios encontrados;
- posibles riesgos de seguridad;
- recomendaciones de hardening;
- observaciones generales sobre la configuración detectada.

Todo el procesamiento ocurre localmente.

---

# Uso de Rich

La biblioteca **Rich** se utiliza para mejorar la presentación de la información en la terminal.

Entre sus funciones se encuentran:

- mostrar mensajes con mejor formato;
- organizar la salida del programa;
- facilitar la lectura de los resultados del escaneo y del análisis generado por la IA.

---

# Requisitos

Antes de ejecutar el proyecto es necesario contar con:

- Python 3
- Nmap instalado
- Ollama instalado
- Modelo **Llama 3** descargado en Ollama

---

# Ejecución

Activar el entorno virtual:

```bash
source .venv/bin/activate
```

Ejecutar el programa:

```bash
python3 IAnmap.py
```

---

# Flujo de uso

1. Ejecutar el programa.
2. Introducir una IP o un dominio.
3. Seleccionar el módulo de análisis de puertos.
4. Esperar a que Nmap complete el escaneo.
5. Revisar el análisis generado por Llama 3.

---

# Aviso legal

Esta herramienta fue desarrollada únicamente con fines educativos y para auditorías autorizadas.

El uso de esta aplicación contra equipos o redes sin autorización puede ser ilegal y es responsabilidad exclusiva del usuario.
