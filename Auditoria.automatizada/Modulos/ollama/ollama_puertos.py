import ollama
from ollama import chat
from rich.console import Console
console = Console()

def analizar_resultados(resultado):
    system_instruction = (
        "Eres un experto en ciberseguridad y auditoría de redes. Tu tarea es analizar "
        "resultados de escaneos de puertos de forma objetiva, precisa y profesional."
    )
    
    prompt_ia = (
        """analiza los siguientes resultados de escaneo de puertos y proporciona un informe detallado:
        debes incluir:
        1. se encontro una vulnerabilidad si o no, y si es asi cual es la vulnerabilidad y su nivel de riesgo.
        2. recomendaciones de mitigacion y remediacion.
        3.posubles pasos a para atacar la red o el sistema.
        \n\n"""
        f"--- RESULTADOS ---\n{resultado}\n-------------------\n"
    )

    try:
        with console.status("[bold magenta]Cargando analisis de puertos...", spinner="bouncingBar"):

            respuesta_ia = chat(
                model='llama3',
                messages=[
                    {'role': 'system', 'content': system_instruction},
                    {'role': 'user', 'content': prompt_ia}
                ],
        )
        return respuesta_ia.message.content
        
    except Exception as e:
        # Esto atrapará el error y te dirá exactamente qué está fallando sin romper el script
        return f"[!] Error al comunicarse con Ollama: {str(e)}"