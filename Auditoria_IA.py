import subprocess
import requests
import sys
import click
import socket
import threading  
import itertools  
import time
import shutil
import os

def limpiar_pantalla():
    os.system('cls' if os.name == 'nt' else 'clear')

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
        self.hilo = threading.Thread(target=self.animar, daemon=True)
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
        resultado = subprocess.run(comando, capture_output=True, text=True, check=True)
        return resultado.stdout
    except subprocess.CalledProcessError as e:
        click.secho(f"\n[-] Error en la ejecución de Nmap. Código: {e.returncode}", fg='red', bold=True)
        sys.exit(1)
    finally:
        animacion.stop()

# --- PASO 3: ANÁLISIS IA ---
def analizar_con_ia(datos_escaneo):
    animacion = AnimacionCarga("Dolphin-Mistral está analizando los resultados (esto puede tardar)...")
    animacion.start() 
    
    url_ollama = "http://localhost:11434/api/generate"
    prompt = f"Actúa como auditor de seguridad. Interpreta este escaneo Nmap de forma concisa. Estructura: 1. Puertos y Servicios, 2. Vulnerabilidades Potenciales, 3. Mitigación.\n\nDatos:\n{datos_escaneo}"
    payload = {"model": "dolphin-mistral", "prompt": prompt, "stream": False}
    
    try:
        
        respuesta = requests.post(url_ollama, json=payload)
        respuesta.raise_for_status()
        return respuesta.json().get('response', '[-] Error: Formato de respuesta inesperado de Ollama.')
    except requests.exceptions.ConnectionError:
        click.secho("\n[-] Error: No se pudo conectar a Ollama. ¿Está el servicio ejecutándose en el puerto 11434?", fg='red', bold=True)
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
    
    while True:
        limpiar_pantalla() 
        
        click.secho("\n" + "=" * 65, fg='magenta', bold=True)
        click.secho(" 🚀 IANMAP - HERRAMIENTA DE AUDITORÍA AVANZADA ".center(65), fg='magenta', bold=True)
        click.secho("=" * 65 + "\n", fg='magenta', bold=True)
        
        click.secho("--- MENÚ PRINCIPAL ---", fg='cyan', bold=True)
        click.echo("1. Escaneo Rápido (Demo)")
        click.echo("2. Escaneo Completo (Auditoría Real)")
        click.echo("3. Salir")
        
        opcion = click.prompt("\n[?] Selecciona una opción", type=int)
        
        if opcion in [1, 2]:
            limpiar_pantalla() 
            click.secho(f"--- CONFIGURANDO ESCANEO (Opción {opcion}) ---", fg='cyan', bold=True)
            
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
                    click.prompt("\n[!] Presiona Enter para volver al menú...", default="", show_default=False)
                    continue
                
            salida_nmap = ejecutar_nmap(target, modo_completo)
            
            limpiar_pantalla()  #
            click.secho("[+] Escaneo terminado exitosamente.\n", fg='green', bold=True)
            
            # --- MENÚ DE RESULTADOS ---
            click.secho("--- FORMATO DE RESULTADOS ---", fg='cyan', bold=True)
            click.echo("1. Mostrar resultados crudos (Nmap Raw)")
            click.echo("2. Resumir con IA (Requiere tiempo)")
            formato = click.prompt("[?] Selecciona cómo ver los resultados", type=int)
            
            limpiar_pantalla()  
            
            if formato == 1:
                click.secho("--- RESULTADOS CRUDOS DE NMAP ---\n", fg='cyan', bold=True)
                click.echo(salida_nmap)
                click.echo("\n" + "-" * 65)
            elif formato == 2:
                click.secho("[!] Procesando análisis con IA. Esto dependerá de tus recursos locales.\n", fg='yellow')
                analisis = analizar_con_ia(salida_nmap)
                
                limpiar_pantalla()  
                click.secho("--- REPORTE DE AUDITORÍA IA ---\n", fg='magenta', bold=True)
                click.echo(analisis)
                click.echo("\n" + "-" * 65)
            else:
                click.secho("[-] Opción de formato no válida.", fg='red')
            
            # Pausa obligatoria para que el usuario pueda leer los resultados antes de limpiar la pantalla de nuevo
            click.prompt("\n[!] Presiona Enter para volver al menú principal...", default="", show_default=False)
            
        elif opcion == 3:
            limpiar_pantalla()
            click.secho("[*] Saliendo...", fg='cyan')
            sys.exit(0)
        else:
            limpiar_pantalla()
            click.secho("[-] Opción no válida.", fg='red')
            time.sleep(1) # Pausa breve para leer el error

if __name__ == "__main__":
    main()