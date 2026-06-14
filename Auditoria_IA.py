import subprocess
import requests
import sys
import click
import socket
import time
import shutil
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

# Instanciamos la consola de rich para manejar la interfaz gráfica de la terminal
console = Console()

# --- VALIDACIONES INICIALES ---
def verificar_dependencias():
    if not shutil.which("nmap"):
        click.secho("[-] Error crítico: Nmap no está instalado o no se encuentra en el PATH del sistema.", fg='red', bold=True)
        sys.exit(1)

# --- PASO 1: RESOLUCIÓN DNS ---
def resolver_dns(dominio):
    console.print(f"[*] Resolviendo el dominio {dominio}...", style="cyan")
    try:
        ip = socket.gethostbyname(dominio)
        console.print(f"[+] Dominio resuelto: {ip}\n", style="bold green")
        return ip
    except socket.gaierror:
        console.print(f"[-] Error: No se pudo resolver '{dominio}'.", style="bold red")
        return None

# --- PASO 2: EJECUCIÓN DE NMAP ---
def ejecutar_nmap(target, modo_completo):
    if modo_completo:
        mensaje = f"[bold cyan]Escaneando TODOS los puertos de {target}...[/bold cyan]"
        comando = ['nmap', '-p-', '-sV', '-T4', target]
    else:
        mensaje = f"[bold cyan]Escaneando puertos principales de {target}...[/bold cyan]"
        comando = ['nmap', '-F', '-sV', '--version-light', '-T4', target]
        
    # Usamos el spinner nativo de rich (mucho más seguro que hilos manuales)
    with console.status(mensaje, spinner="dots"):
        try:
            resultado = subprocess.run(comando, capture_output=True, text=True, check=True)
            return resultado.stdout
        except subprocess.CalledProcessError as e:
            console.print(f"\n[-] Error en la ejecución de Nmap. Código: {e.returncode}", style="bold red")
            sys.exit(1)

# --- PASO 3: ANÁLISIS IA ---
def analizar_con_ia(datos_escaneo):
    mensaje = "[bold cyan]Dolphin-Mistral está analizando los resultados (esto puede tardar)...[/bold cyan]"
    
    # Refinamos el prompt para obligar a la IA a usar Markdown estructurado
    url_ollama = "http://localhost:11434/api/generate"
    prompt = (
        "Actúa como auditor de seguridad. Interpreta este escaneo Nmap de forma concisa. "
        "Responde ESTRICTAMENTE en formato Markdown utilizando listas, negritas y saltos de línea. "
        "Estructura obligatoria:\n"
        "### 1. Puertos y Servicios\n"
        "### 2. Vulnerabilidades Potenciales\n"
        "### 3. Mitigación Recomendada\n\n"
        f"Datos del escaneo:\n{datos_escaneo}"
    )
    payload = {"model": "dolphin-mistral", "prompt": prompt, "stream": False}
    
    with console.status(mensaje, spinner="bouncingBar"):
        try:
            respuesta = requests.post(url_ollama, json=payload)
            respuesta.raise_for_status()
            return respuesta.json().get('response', '[-] Error: Formato de respuesta inesperado de Ollama.')
        except requests.exceptions.ConnectionError:
            console.print("\n[-] Error: No se pudo conectar a Ollama. ¿Está el servicio ejecutándose en el puerto 11434?", style="bold red")
            sys.exit(1)
        except Exception as e:
            console.print(f"\n[-] Error inesperado de API: {e}", style="bold red")
            sys.exit(1)

# --- INTERFAZ ---
@click.command()
def main():
    verificar_dependencias()
    
    console.print("\n" + "=" * 65, style="bold magenta")
    console.print(" 🚀 IANMAP - HERRAMIENTA DE AUDITORÍA AVANZADA ", style="bold white on magenta", justify="center")
    console.print("=" * 65 + "\n", style="bold magenta")
    
    while True:
        console.print("--- MENÚ PRINCIPAL ---", style="bold cyan")
        click.echo("1. Escaneo Rápido (Demo)")
        click.echo("2. Escaneo Completo (Auditoría Real)")
        click.echo("3. Salir")
        
        opcion = click.prompt("\n[?] Selecciona una opción", type=int)
        
        if opcion in [1, 2]:
            modo_completo = (opcion == 2)
            
            if modo_completo:
                console.print("\n[!] ADVERTENCIA: Has seleccionado 'Escaneo Completo'.", style="bold yellow")
                console.print("[!] Este proceso auditará los 65,535 puertos. Puede tardar varios minutos.", style="yellow")
            
            click.echo("\n1. Dominio (DNS)\n2. Dirección IP")
            tipo = click.prompt("[?] Tipo de objetivo", type=int)
            
            target = click.prompt("[>] Ingresa el objetivo")
            if tipo == 1:
                target = resolver_dns(target)
                if not target: 
                    continue
                
            salida_nmap = ejecutar_nmap(target, modo_completo)
            console.print("[+] Escaneo terminado exitosamente.\n", style="bold green")
            
            # --- MENÚ DE RESULTADOS ---
            console.print("--- FORMATO DE RESULTADOS ---", style="bold cyan")
            click.echo("1. Mostrar resultados crudos (Nmap Raw)")
            click.echo("2. Resumir con IA (Requiere tiempo)")
            formato = click.prompt("[?] Selecciona cómo ver los resultados", type=int)
            
            if formato == 1:
                # Muestra el Nmap crudo dentro de un panel con bordes
                panel_crudo = Panel(salida_nmap, title="[bold cyan]Resultados Crudos de Nmap[/bold cyan]", border_style="cyan")
                console.print("\n")
                console.print(panel_crudo)
                console.print("\n")
                
            elif formato == 2:
                console.print("\n[!] El procesamiento no tiene límite de tiempo y dependerá de los recursos locales.", style="yellow")
                analisis = analizar_con_ia(salida_nmap)
                
                # Renderiza el Markdown devuelto por la IA y lo mete en un panel
                md_render = Markdown(analisis)
                panel_ia = Panel(md_render, title="[bold magenta]Reporte de Auditoría IA[/bold magenta]", border_style="magenta", padding=(1, 2))
                console.print("\n")
                console.print(panel_ia)
                console.print("\n")
            else:
                console.print("[-] Opción de formato no válida.", style="bold red")
            
        elif opcion == 3:
            console.print("[*] Saliendo...", style="cyan")
            sys.exit(0)
        else:
            console.print("[-] Opción no válida.", style="bold red")

if __name__ == "__main__":
    main()