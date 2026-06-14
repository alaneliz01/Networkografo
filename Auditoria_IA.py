import subprocess
import requests
import sys
import click
import socket
import threading  
import itertools  
import time
import shutil

# --- ANIMACIÓN DE CARGA ---
class AnimacionCarga:
    def __init__(self, mensaje):
        self.mensaje = mensaje
        self.animando = False
        self.hilo = None

    def animar(self):
        spinner = itertools.cycle(['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'])
        while self.animando:
            sys.stdout.write(f'\r\033[36m[*] {self.mensaje} {next(spinner)}\033[0m')
            sys.stdout.flush()
            time.sleep(0.1)
        # Limpia la línea al terminar
        sys.stdout.write('\r' + ' ' * (len(self.mensaje) + 15) + '\r')
        sys.stdout.flush()

    def start(self):
        self.animando = True
        self.hilo = threading.Thread(target=self.animar, daemon=True) # Daemon para que muera con el programa principal
        self.hilo.start()

    def stop(self):
        self.animando = False
        if self.hilo:
            self.hilo.join()

# --- VALIDACIONES INICIALES ---
def verificar_dependencias():
    if not shutil.which("nmap"):
        click.secho("[-] Error crítico: Nmap no está instalado o no se encuentra en el PATH del sistema.", fg='red', bold=True)
        sys.exit(1)

# --- PASO 1: RESOLUCIÓN DNS ---
def resolver_dns(dominio):
    click.secho(f"[*] Resolviendo el dominio {dominio}...", fg='cyan')
    try:
        ip = socket.gethostbyname(dominio)
        click.secho(f"[+] Dominio resuelto: {ip}\n", fg='green', bold=True)
        return ip
    except socket.gaierror:
        click.secho(f"[-] Error: No se pudo resolver '{dominio}'.", fg='red', bold=True)
        return None

# --- PASO 2: EJECUCIÓN DE NMAP ---
def ejecutar_nmap(target, modo_completo):
    if modo_completo:
        mensaje = f"Escaneando TODOS los puertos de {target}..."
        comando = ['nmap', '-p-', '-sV', '-T4', target]
    else:
        mensaje = f"Escaneando puertos principales de {target}..."
        comando = ['nmap', '-F', '-sV', '--version-light', '-T4', target]
        
    animacion = AnimacionCarga(mensaje)
    animacion.start() 
    
    try:
        # check=True levanta CalledProcessError si nmap falla
        resultado = subprocess.run(comando, capture_output=True, text=True, check=True)
        return resultado.stdout
    except subprocess.CalledProcessError as e:
        click.secho(f"\n[-] Error en la ejecución de Nmap. Código: {e.returncode}", fg='red', bold=True)
        sys.exit(1)
    finally:
        animacion.stop()

# --- PASO 3: ANÁLISIS IA ---
def analizar_con_ia(datos_escaneo):
    animacion = AnimacionCarga("Dolphin-Mistral está analizando los resultados...")
    animacion.start() 
    
    url_ollama = "http://localhost:11434/api/generate"
    prompt = f"Actúa como auditor de seguridad. Interpreta este escaneo Nmap de forma concisa. Estructura: 1. Puertos y Servicios, 2. Vulnerabilidades Potenciales, 3. Mitigación.\n\nDatos:\n{datos_escaneo}"
    payload = {"model": "dolphin-mistral", "prompt": prompt, "stream": False}
    
    try:
        # Timeout añadido para evitar bloqueos infinitos
        respuesta = requests.post(url_ollama, json=payload, timeout=60)
        respuesta.raise_for_status()
        return respuesta.json().get('response', '[-] Error: Formato de respuesta inesperado de Ollama.')
    except requests.exceptions.ConnectionError:
        click.secho("\n[-] Error: No se pudo conectar a Ollama. ¿Está el servicio ejecutándose en el puerto 11434?", fg='red', bold=True)
        sys.exit(1)
    except requests.exceptions.Timeout:
        click.secho("\n[-] Error: Tiempo de espera agotado al consultar a la IA.", fg='red', bold=True)
        sys.exit(1)
    except Exception as e:
        click.secho(f"\n[-] Error inesperado de API: {e}", fg='red', bold=True)
        sys.exit(1)
    finally:
        animacion.stop()

# --- INTERFAZ ---
@click.command()
def main():
    verificar_dependencias()
    
    click.secho("\n" + "=" * 65, fg='magenta', bold=True)
    click.secho(" 🚀 HERRAMIENTA DE AUDITORÍA AVANZADA ".center(65), fg='magenta', bold=True)
    click.secho("=" * 65 + "\n", fg='magenta', bold=True)
    
    while True:
        click.secho("--- MENÚ PRINCIPAL ---", fg='cyan', bold=True)
        click.echo("1. Escaneo Rápido (Demo)")
        click.echo("2. Escaneo Completo (Auditoría Real)")
        click.echo("3. Salir")
        
        opcion = click.prompt("\n[?] Selecciona una opción", type=int)
        
        if opcion in [1, 2]:
            modo_completo = (opcion == 2)
            
            if modo_completo:
                click.secho("\n[!] ADVERTENCIA: Has seleccionado 'Escaneo Completo'.", fg='yellow', bold=True)
                click.secho("[!] Este proceso auditará los 65,535 puertos. Puede tardar varios minutos.", fg='yellow')
            
            click.echo("\n1. Dominio (DNS)\n2. Dirección IP")
            tipo = click.prompt("[?] Tipo de objetivo", type=int)
            
            target = click.prompt("[>] Ingresa el objetivo")
            if tipo == 1:
                target = resolver_dns(target)
                if not target: 
                    continue
                
            salida_nmap = ejecutar_nmap(target, modo_completo)
            click.secho("[+] Escaneo terminado exitosamente.\n", fg='green', bold=True)
            
            analisis = analizar_con_ia(salida_nmap)
            click.secho("\n--- REPORTE DE AUDITORÍA IA ---", fg='cyan', bold=True)
            click.echo(analisis)
            click.echo("\n" + "-" * 65 + "\n")
            
        elif opcion == 3:
            click.secho("[*] Saliendo...", fg='cyan')
            sys.exit(0)
        else:
            click.secho("[-] Opción no válida.", fg='red')

if __name__ == "__main__":
    main()