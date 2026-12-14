# Algorithmic Code Hardening Loop (`hardening-loop`)

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Quality Gate](https://img.shields.io/badge/quality--gate-passing-brightgreen.svg)](https://github.com/felipe_gonzalez/hardening-loop)
[![Type Checked](https://img.shields.io/badge/mypy-strict-blue.svg)](https://mypy.readthedocs.io/)
[![Linter](https://img.shields.io/badge/ruff-clean-green.svg)](https://docs.astral.sh/ruff/)
[![Schema Enforcement](https://img.shields.io/badge/json--schema-fail--closed-critical.svg)](schemas/)
[![Constitution](https://img.shields.io/badge/governed--by-AGENTS.md-orange.svg)](AGENTS.md)

**Algorithmic Code Hardening Loop** es un framework determinista y ejecutable diseñado para auditar, simplificar, verificar y codificar reglas de calidad sobre código generado por Inteligencia Artificial y agentes autónomos.

Implementa operativamente el ciclo de 5 pasos de **Musk / Zechner** integrado con el ciclo de vida **CLOOP** (*Clarify $\to$ Layout $\to$ Operate $\to$ Observe $\to$ Reflect $\to$ Reconcile $\to$ Handoff*).

---

## 🏗️ Invariantes de Orden Cero & Filosofía

1. **Prohibición de Auto-Admisión (Leyes VIII y XII):** Ningún agente puede auto-aprobar o promover reglas al estado canónico. Toda promoción canónica requiere revisión humana acreditada fuera de este CLI. La [Aduana de Conocimiento](src/hardening_loop/admission.py) registra una decisión local con identidad declarada, no una firma ni una publicación.
2. **Principio Fail-Closed (Ley VIII):** Si un hash SHA-256 no coincide, un schema JSON falla o un test no pasa, el sistema **aborta inmediatamente** en modo seguro. Cero degradación silenciosa.
3. **Señales antes que Relato (Ley XI):** Toda mutación produce un [EvidenceEnvelope](src/hardening_loop/models.py) inmutable indexado por hashes SHA-256 de entrada y salida. Las explicaciones en lenguaje natural sin evidencia verificable carecen de validez.
4. **Anti-Ferrari / Simplicidad (Ley III):** Arquitectura minimalista sin dependencias pesadas ni capas de abstracción ornamentales.

---

## 🔄 El Ciclo de 5 Fases

```mermaid
flowchart LR
    A["1. QUESTION<br/><i>requirements_audit.json</i>"] --> B["2. DELETE<br/><i>deletion_candidates.json<br/>diff.patch</i>"]
    B --> C["3. SIMPLIFY<br/><i>contract_diff.json</i>"]
    C --> D["4. VERIFY<br/><i>test_results.json<br/>benchmark.json</i>"]
    D --> E["5. CODIFY<br/><i>knowledge_candidate.yaml<br/>(PENDING_REVIEW)</i>"]
    E -.-> F["ADUANA (Humano)<br/><i>admission_record.json</i>"]
```

| Fase | Responsabilidad Primaria | Artefacto Generado | Criterio de Verificación |
| :--- | :--- | :--- | :--- |
| **`question`** | Cuestionar supuestos, clasificar requerimientos (`explicit`, `inferred`, `historical`, `security_constraint`). | `requirements_audit.json` | Auditoría de requerimientos completada sin supuestos huérfanos. |
| **`delete`** | Detectar y podar código muerto, wrappers superfluos y herramientas no whitelisteadas. | `deletion_candidates.json`<br/>`diff.patch`<br/>`rollback_reference.json` | Generación de snapshot y diff de reversión hermético. |
| **`simplify`** | Inventariar firmas e inferir tipos de retorno. | `contract_diff.json` | Inventario generado; la compatibilidad entre revisiones no se verifica. |
| **`verify`** | Ejecutar suites de pruebas, tests de regresión y benchmarks de rendimiento. | `test_results.json`<br/>`benchmark.json`<br/>`runtime_evidence.json` | Status `PASS` en suite determinista (`pytest`). |
| **`codify`** | Extraer reglas formales candidatas vinculadas a `evidence_id`. | `knowledge_candidate.yaml`<br/>`admission_record.json` | Candidato estructurado en estado `PENDING_REVIEW` para la Aduana. |

Sin comparación entre revisiones, `interface_breaking_changes_detected` y
`contract_analysis[].breaking_change` contienen `null` en el sobre JSON y en
`contract_diff.json`. Los lectores deben tratarlo como indeterminado, no como
cero rupturas ni como ausencia de una ruptura en esa firma.

El estado final de una ejecución se lee del manifiesto `evidence_manifest.json`,
verificado con `hardening-loop inspect`. La ejecución completa ya no registra
`hardening_run_completed` ni `hardening_manifest_written` en el WAL local
antes de publicar el manifiesto: una escritura fallida no es un éxito. El
esquema y los eventos históricos siguen siendo legibles. La exportación
PostHog desde un manifiesto no cambia.

---

## 🚦 Máquina de Estados y Gobernanza (Knowledge Admission Gate)

```text
 [DRAFT] 
    │ (Cálculo de digest SHA-256 inicial)
    ▼
 [AUDITING] 
    │ (Ejecución de fases question, delete y simplify)
    ▼
 [PATCH_PROPOSED] 
    │ (Suite de verificación y tests TDD en VerifyPhase)
    ▼
 [VERIFIED] 
    │ (Generación de KnowledgeCandidate en CodifyPhase)
    ▼
 [KNOWLEDGE_CANDIDATE] (Estado: PENDING_REVIEW)
    │
    ├──────────────────────────────────────────┐
    ▼ (Aprobación explícita del Humano)       ▼ (Rechazo fundamentado)
 [ADMITTED]                                [REJECTED / OBSOLETE]
    │
    │ (Formalización en test determinista o regla en CI)
    ▼
 [CANONICAL]
    │
    ▼ (Superado por nuevo aprendizaje)
 [DEPRECATED]
```

---

## 🚀 Quickstart & Instalación

### Requisitos
- **Python:** $\ge 3.10$ (probado en Python 3.10 – 3.14)
- **Gestor:** `uv` o `pip` estándar

### Instalación en un paso

```bash
# Clonar repositorio
git clone https://github.com/felipe_gonzalez/hardening-loop.git
cd hardening-loop

# Crear entorno virtual e instalar dependencias de desarrollo
make install
```

---

## 💻 Uso del CLI

### 1. Ejecutar el Ciclo Completo sobre un Target

```bash
# Ejecutar todas las 5 fases sobre un archivo o directorio
hardening-loop run --target fixtures/qwen-tool-loop.py --phase all --output evidence/run-001
```

Salida esperada:
```text
=== Algorithmic Code Hardening Loop v0.3 ===
Target: /path/to/target.py
Output: /path/to/evidence/run-001
Initial State: DRAFT
[QUESTION] Status: PASS | Output Hash: f419be2d36a1... | ID: evi-f419be2d36a1
[DELETE] Status: PASS | Output Hash: ac3c99f15c78... | ID: evi-ac3c99f15c78
[SIMPLIFY] Status: PASS | Output Hash: fbeaef974e9b... | ID: evi-fbeaef974e9b
[VERIFY] Status: PASS | Output Hash: b3e5f70966b6... | ID: evi-b3e5f70966b6
[CODIFY] Status: PASS | Output Hash: 70e8461bfa93... | ID: evi-70e8461bfa93
Final State: KNOWLEDGE_CANDIDATE
Evidence artifacts successfully generated in evidence/run-001
```

### 2. Ejecutar Fases Individuales

```bash
# Solo cuestionamiento y auditoría de requerimientos
hardening-loop run --target src/ --phase question --output evidence/audit-01

# Solo verificaciones estáticas (no ejecuta las pruebas del objetivo)
hardening-loop run --target src/ --phase verify --output evidence/verify-01
hardening-loop inspect evidence/verify-01
```

Cada fase aislada y cada ciclo escriben un manifiesto terminal inspeccionable.
Con `--json`, el ciclo devuelve el manifiesto y la fase aislada conserva su sobre.

### 3. CODIFY y revisión local de propuestas

```bash
# Registrar una aceptación local (alternativa al rechazo)
hardening-loop review evidence/run-001/knowledge_candidate.yaml --admit --reviewer "felipe-lead-architect" --notes "Validado contra política de seguridad"

# O registrar un rechazo local (en lugar de aceptar)
hardening-loop review evidence/run-001/knowledge_candidate.yaml --reject --reviewer "felipe-lead-architect" --notes "Falso positivo en entorno de pruebas"
```

CODIFY propone reglas `PENDING_REVIEW` sólo a partir de observaciones de
QUESTION, DELETE o VERIFY, con la referencia de la fase que produjo cada
observación. Las recomendaciones de conservar la procedencia de los sobres y
exigir revisión humana son criterios del método, no hallazgos automáticos.
Ejecutar CODIFY sin fases previas no acredita candidatos.

`validate` y `review` comprueban todo el lote antes de darlo por válido.
La decisión se registra una sola vez en `knowledge_candidate.yaml.review.json`
e incluye el SHA-256 del YAML original. No modifica el lote ni su manifiesto.
La etiqueta de revisor es declarada y `--admit` no promueve ni publica reglas.

---

## 🛠️ Comandos de Calidad y Verificación (`make`)

El repositorio cuenta con un pipeline determinista de un solo paso:

```bash
# Gate Unificado: Lint + Typecheck + Tests (MANDATORIO antes de cualquier commit)
make check

# Comandos individuales
make lint        # Ejecuta ruff check sobre src/ y tests/
make typecheck   # Ejecuta mypy en modo estricto
make format      # Formatea código y ordena imports con ruff
make test        # Ejecuta la suite completa de pytest
make clean       # Limpia caches, bytecode y artefactos temporales
make audit-qwen  # Ejecuta auditoría de prueba end-to-end sobre el fixture
```

---

## 📂 Estructura del Repositorio

```text
hardening-loop/
├── AGENTS.md                  # Constitución de Código Agéntico & Directrices (SSOT)
├── Makefile                   # Comandos deterministas de calidad y ejecución
├── pyproject.toml             # Configuración de paquete, ruff, mypy y pytest
├── pyrightconfig.json         # Configuración del servidor de tipos para el IDE
├── schemas/                   # JSON Schemas normativos (Draft-7)
│   ├── evidence_envelope.schema.json
│   ├── knowledge_candidate.schema.json
│   └── work_unit.schema.json
├── src/
│   └── hardening_loop/
│       ├── admission.py       # Knowledge Admission Gate (Aduana)
│       ├── cli.py             # CLI parser y comandos (run, review)
│       ├── models.py          # Dataclasses inmutables y digests criptográficos
│       ├── runner.py          # Orquestador del ciclo de 5 fases
│       ├── schema_validator.py# Validador JSON Schema Fail-Closed
│       ├── states.py          # Máquina de estados formal
│       └── phases/            # Implementación de las 5 fases
│           ├── base.py
│           ├── question.py
│           ├── delete.py
│           ├── simplify.py
│           ├── verify.py
│           └── codify.py
├── tests/                     # Suite de pruebas automatizadas (TDD)
│   ├── test_admission.py
│   ├── test_evidence.py
│   ├── test_invariants.py
│   ├── test_l1_implementation.py
│   ├── test_l2_contracts.py
│   ├── test_l3_epistemic.py
│   ├── test_phases.py
│   ├── test_qwen_loop_audit.py
│   ├── test_schema_validation.py
│   └── test_states.py
├── fixtures/                  # Targets de prueba (e.g. qwen-tool-loop.py)
└── docs/                      # Especificación formal y planes de trabajo
    └── spec_v0.1.md
```

---

## 📜 Gobernanza y Desarrollo Agéntico

Para consultar las leyes constitucionales completas, la metodología **Ask-to-Cole**, el protocolo de comunicación **Cold Re-Entry** y el desacoplamiento **Builder/Driver**, revisá:
- 📖 [AGENTS.md](AGENTS.md) — Constitución Agéntica y Directrices Operativas.
- 📐 [docs/spec_v0.1.md](docs/spec_v0.1.md) — Especificación Técnica Formal v0.1.

---

## 📄 Licencia

MIT © Felipe González
