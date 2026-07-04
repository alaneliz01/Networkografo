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
        1. Resumen de los puertos abiertos y servicios detectados.
        2. Posibles vulnerabilidades asociadas a los servicios encontrados.
        3. Recomendaciones de seguridad para mitigar riesgos.
        4. Cualquier hallazgo relevante que pueda afectar la seguridad de la red.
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