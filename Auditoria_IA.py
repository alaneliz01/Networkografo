import subprocess
import requests
import sys
import click
import socket
import threading  
import itertools  
import time       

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
            
        sys.stdout.write('\r' + ' ' * (len(self.mensaje) + 10) + '\r')

    def start(self):
        self.animando = True
        self.hilo = threading.Thread(target=self.animar)
        self.hilo.start()

    def stop(self):
        self.animando = False
        if self.hilo:
            self.hilo.join()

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

# --- PASO 2: EJECUCIÓN DE NMAP (SELECTOR DE MODO) ---
def ejecutar_nmap(target, modo_completo):
    if modo_completo:
        mensaje = f"Escaneando TODOS los puertos de {target}..."
        # -p- (todos los puertos), -sV (versiones), -T4 (velocidad)
        comando = ['nmap', '-p-', '-sV', '-T4', target]
    else:
        mensaje = f"Escaneando puertos principales de {target}..."
        # -F (Top 100), --version-light (rápido)
        comando = ['nmap', '-F', '-sV', '--version-light', '-T4', target]
        
    animacion = AnimacionCarga(mensaje)
    animacion.start() 
    
    try:
        resultado = subprocess.run(comando, capture_output=True, text=True, check=True)
        animacion.stop() 
        return resultado.stdout
    except Exception as e:
        animacion.stop()
        click.secho(f"[-] Error al ejecutar Nmap: {e}", fg='red', bold=True)
        sys.exit(1)

# --- PASO 3: ANÁLISIS IA ---
def analizar_con_ia(datos_escaneo):
    animacion = AnimacionCarga("Dolphin-Mistral está analizando...")
    animacion.start() 
    
    url_ollama = "http://localhost:11434/api/generate"
    prompt = f"Analista de seguridad: Interpreta este Nmap concisamente. Estructura: 1.Puertos/Servicios, 2.Vulnerabilidades, 3.Mitigación.\n\nDatos:\n{datos_escaneo}"
    
    payload = {"model": "dolphin-mistral", "prompt": prompt, "stream": False}
    
    try:
        respuesta = requests.post(url_ollama, json=payload)
        respuesta.raise_for_status()
        animacion.stop() 
        return respuesta.json()['response']
    except Exception as e:
        animacion.stop()
        click.secho(f"[-] Error conexión Ollama: {e}", fg='red', bold=True)
        sys.exit(1)

# --- PASO 4: INTERFAZ ---
@click.command()
def main():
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
            target = resolver_dns(click.prompt("[>] Ingresa el objetivo")) if tipo == 1 else click.prompt("[>] Ingresa la IP")
            
            if not target: continue
                
            salida_nmap = ejecutar_nmap(target, modo_completo)
            click.secho("[+] Escaneo terminado.\n", fg='green', bold=True)
            click.echo(analizar_con_ia(salida_nmap))
            
        elif opcion == 3:
            sys.exit(0)

if __name__ == "__main__":
    main()