import subprocess
import shutil
from rich.console import Console
console = Console()
#======================================================================================
#                             FUNCIONES                                     
#=====================================================================================
def escaneo_puertos(ip):
    comando = [
        "nmap","-T5","-p-","--min-rate", "5000",ip
    ]
    return ejecutar(comando)


def ejecutar(comando):
    try:
        with console.status("[bold magenta]Cargando analisis de puertos...", spinner="bouncingBar"):
            # Verificar si nmap está instalado
            if not shutil.which("nmap"):
                return "Error: nmap no está instalado. Por favor, instálalo para continuar."
            # Ejecutar el comando y capturar la salida
            resultado = subprocess.run(
                comando,
                capture_output=True,
                text=True,
                check=True
            )
            print("[+] Escaneo de puertos completado.")
            return resultado

    except subprocess.CalledProcessError as error:
        return error.stderr

    except Exception as error:
        return str(error)

