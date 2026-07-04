import os
import re
import sys
import time
import socket
import ipaddress
from rich.console import Console
from Modulos.analisis_puertos.puertos import escaneo_puertos
from Modulos.ollama.ollama_puertos import analizar_resultados

console = Console()

def limpiar_pantalla():
    os.system('cls' if os.name == 'nt' else 'clear')
# aqui se puede agregar la funcion de limpiar pantalla para que se pueda usar en todo el programa
# y tambien para generar texto con formato secuencial.
def imprimir_secuencial(texto, velocidad=0.03):
    for caracter in texto:
        sys.stdout.write(caracter)
        sys.stdout.flush()
        time.sleep(velocidad)
    print("\n")
    
def determinar_objetivo(objetivo):
    #Detecta si es IP o Dominio, y resuelve el dominio si es necesario
    patron_ip = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    
    if re.match(patron_ip, objetivo):
        return objetivo
    else:
        print(f"\n[*] Detectado como dominio. Resolviendo {objetivo}...")
        try:
            ip_resuelta = socket.gethostbyname(objetivo)
            print(f"[+] Dominio resuelto a IP: {ip_resuelta}")
            return ip_resuelta
        except socket.gaierror:
            print(f"[-] Error: No se pudo resolver el dominio '{objetivo}'.")
            sys.exit(1)


def es_ip_valida(objetivo):
    try:
        ipaddress.ip_address(objetivo)
        return True
    except ValueError:
        return False
    
#======================================================================================================
#                                        INICIO DEL PROGRAMA
#======================================================================================================
def main():
    limpiar_pantalla()
    print("=" * 50)
    print(" Auditoria Automatizada ")
    print("=" * 50 + "\n")

    # 1. Pedir objetivo una sola vez
    objetivo = input("[>] Ingresa el objetivo (IP o Dominio): ")
    objetivo = determinar_objetivo(objetivo)

    if not objetivo:
        return

    # 2. Menú de módulos
    print("\n--- MÓDULOS DISPONIBLES ---")
    print("""
          1. Análisis de Puertos
          2. Vacio
          3. Vacio
          4. Vacio
          5. Salir
          """)   
    
    opcion = input("\n[?] Selecciona (1/2/3/4/5): ")
    while True:
        if opcion == "1":
            print(f"\n[*] Iniciando módulo de Análisis de Puertos contra {objetivo}...")
            
            resultados = escaneo_puertos(objetivo)
            print("[+] Escaneo de puertos completado:")
            print("-----Resultados del escaneo de puertos-----\n")
            imprimir_secuencial(resultados.stdout)

            print("[+] Analizando resultados con IA...")
            analisis_ia = analizar_resultados(resultados)
            print("")
            print("--- REPORTE DE IA ---\n")
            imprimir_secuencial(analisis_ia)
            break

        elif opcion == "2":
            print(f"por ahora no hay nada")
            break
        elif opcion == "3":
            print(f"por ahora no hay nada")
            break
        elif opcion == "4":
            print(f"por ahora no hay nada")
            break
        elif opcion == "5":
            print("[*] Saliendo...")
            sys.exit(0)
            break
        else:
            print("[-] Opción no válida.")

if __name__ == "__main__":
    main()