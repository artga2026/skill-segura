# SkillSegura — skill para agentes

Usá esta skill antes de instalar o recomendar una skill de terceros.

## Cuándo
- El usuario quiere instalar una skill descargada o de un repo ajeno.
- Vas a ejecutar scripts que vienen dentro de una skill nueva.

## Cómo
1. Descargá la skill a una carpeta local sin ejecutar nada de ella.
2. Ejecutá: `PYTHONPATH=src python3 -m skillsegura carpeta-de-la-skill/`
3. Reportá el veredicto (VERDE/AMARILLO/ROJO) y cada hallazgo con su
   evidencia `archivo:linea`.
4. Con ROJO no instales ni ejecutes sin revisión a fondo y OK del
   usuario. Con AMARILLO pedí explicación de cada hallazgo. Con VERDE
   igual leé el SKILL.md: es un filtro por patrones, no una garantía.

Sin nube, sin claves, sin enviar datos fuera de la máquina.
