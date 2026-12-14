# Hardening Loop CLI: plan de cierre

Base de integración: main en `83e1c5bd58c65b84a8ae9b953a83edc92dbb0e37`.

1. Aplicar el mismo cierre terminal a una fase aislada y al ciclo, preservando el sobre JSON aislado. Usar el contrato de validación del manifiesto en los lectores. VERIFY debe bloquear ante cobertura nula; un fallo o bloqueo interrumpe el ciclo.
2. Validar lotes completos y registrar la decisión de revisión en un archivo aparte, vinculado al SHA-256 del original. La decisión local no autentica al revisor ni publica conocimiento. CODIFY se alimenta de observaciones de fases previas y no declara candidatos cuando no los hay.
3. Compartir la recolección de fuentes Python, mantener el orden y reportar errores de lectura o recorrido. DELETE sigue siendo diagnóstico; SIMPLIFY no afirma compatibilidad sin comparación.

Aceptación: ejecución de las cinco fases juntas y separadas, controles negativos para cobertura y persistencia, serie de regresión, Ruff y mypy. No incluye cambios de esquemas, del plugin privado, del MCP, de dependencias ni de infraestructura.

Esta versión pública omite referencias privadas de revisión y conserva el alcance técnico.
