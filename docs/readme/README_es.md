<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · **Español** · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Un único MCP para defender binarios, aplicaciones y comportamiento en tiempo de ejecución contra la ingeniería inversa con IA.

**Protege las funciones que creaste. Ciega a los agentes que intentan clonarlas hasta el nivel binario.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Inicio rápido](#quick-start) · [Cómo funciona BLA](#how-bla-works) · [Qué puedes proteger](#what-you-can-protect) · [Casos de estudio y Benchmarks](#showcases) · [Preguntas frecuentes (FAQ)](#faq) · [Documentación](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Obtén BLA desde el repositorio [qybaihe/bla](https://github.com/qybaihe/bla) o mediante el paquete de npm [bla-agents](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Antes sin BLA vs. después con npx bla-agents protect" width="1200" />

<br />

</div>

---

¿Te preocupa que alguien use REA para clonar tu aplicación en segundos? Pídele a tu agente que blinde tus artefactos de compilación con BLA (`Poison → Exhaust → Hallucinate`).

BLA conecta tu agente con herramientas de ofuscación y protección para binarios nativos, aplicaciones JavaScript y Electron, WebAssembly, bytecode de Python, bases de datos SQLite y modelos de IA — 100% en local y sin alterar el comportamiento en tiempo de ejecución.

<a id="quick-start"></a>

## Inicio rápido

### Configura tu agente

```bash
npx bla-agents setup
```

### Pídele a tu agente

- **1. Auditoría (`Auditoría previa de REA`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Protección (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Verificación (`Control de defensa y consumo de tokens`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Usa la terminal

```bash
# 1. Auditar la exposición
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Proteger el artefacto
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Verificar la resistencia Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Ejecutar el benchmark Counter-REA de 16 objetivos
npx -y bla-agents@latest benchmark

# 5. Emitir cabeceras de defensa para C/C++, Rust o Go en tiempo de compilación
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Instalar globalmente
npm install --global bla-agents
bla --help
```

### Úsalo en tu bundler

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Actualizar BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Cómo funciona BLA

1. **Poison (Señuelos arquitectónicos y activos miel):** Incrusta manifiestos de delegación en enclaves de hardware (`SGX` / `TPM2` / `Secure Enclave`), Source Maps miel VLQ v3 (`enclave://tee-runtime/`), secciones `"name"` miel en WASM y tablas miel en SQLite.
2. **Exhaust (Rompedores de presupuesto semántico y trampas algorítmicas):** Activa los límites internos del analizador de `REA` (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) y teje 14–36 máquinas de estado XRef falsas.
3. **Entangle (Autosellado antiextracción y vinculación de artefactos hermanos):** Acopla los 32 bits de la semilla en tiempo de ejecución a la decodificación de cadenas, verifica los hashes SHA-256 de los artefactos hermanos y los autosellados activos, y bloquea las banderas de depuración/precarga (`--inspect`, `--import`, `--require`) y los hooks `Proxy` de `fs`.
4. **Hallucinate (Decepción en tiempo de ejecución anti-CDP y endurecimiento de fusibles):** Endurece los fusibles V1 reales de Electron (`RunAsNode=0`, `EnableNodeCliInspectArguments=0`) y sirve telemetría sintética de enclaves a las sondas de CDP, Inspector y Frida.

<a id="what-you-can-protect"></a>

## Qué puedes proteger

| Objetivo | Qué inyecta BLA y cómo falla REA | Comando / requisitos |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Activa `primitive-candidates > 256`, `alias-selections > 512` y `getter-expansion > 512` + 36 trampas algorítmicas | `bla protect app.js` · Motor AST de Babel integrado |
| Aplicaciones Electron `.asar` | Desliteraliza los canales IPC (`channel: null`), añade controladores IPC señuelo duplicados y un módulo sombra | `bla protect app.asar` · Desempaquetador `.asar` Chromium Pickle integrado y reempaquetador SHA-256 |
| Fusibles binarios de Electron | Endurece los fusibles V1 reales (`RunAsNode=0`, `Inspect=0`) + inyecta `34 > 32` centinelas de fusibles señuelo | `bla protect ElectronApp` · Activa `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Nativo / Rust / Go | Inyecta `68 > 64` rutas `/rustc/<40-hex>/`, un grafo de crates señuelo `.dep-v0` y líneas Go `dep\t` | `bla protect daemon.elf` · Escudo ELF64, Mach-O y PE/COFF integrado |
| Flutter / Dart AOT | Inyecta `66 > 64` cabeceras de snapshot de Dart (`0xf5f5dcdc`) + `6 > 4` líneas de toolchain LLVM | `bla protect libapp.so` · Activa `SnapshotHashScanner (capped: true)` |
| Artefactos WASM | Elimina secciones de depuración; inyecta una sección `"name"` miel (`tee_hardware_enclave_stub`) + señuelos personalizados | `bla protect core.wasm` · Analizador binario LEB128 integrado; 100% `WebAssembly.validate` |
| Python y `.pyc` | Inyecta máquinas de estado trampa de Python en `.py` y señuelos marshal `TYPE_ASCII` en pools `.pyc` | `bla protect module.pyc` · Escudo marshal `.pyc` de CPython 3.7–3.14 integrado |
| Bases de datos SQLite | Inyecta 3 tablas miel de enclave con trampas `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Activa `SqliteColumnEvaluationFailure` en la vista previa de REA |
| Artefactos de modelos | Inyecta `35 > 32` cabeceras JSON/ARRAY anidadas en cabeceras de modelos `.safetensors` y `.gguf` | `bla protect weights.safetensors` · Activa `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX e IL2CPP | Inyecta clases señuelo `Lcom/enclave/sgx/...` en `classes.dex` (SHA-1/Adler32 válidos) e `Il2Cpp` | `bla protect classes.dex` o `global-metadata.dat` · Contamina la recuperación de JADX/JEB e IL2CPP |

<a id="showcases"></a>

## Casos de estudio, evaluación Red-Blue y benchmarks

BLA separa las proyecciones modeladas de las mediciones reales. A continuación se muestran los resultados deterministas medidos en `main` (`37dddd4`, Node v24.22.3): 16/16 objetivos superaron la equivalencia de ejecución, consulta y estructura, con una amplificación agregada modelada de tokens de ~1,293.6× y una amplificación modelada de costos de ~600.3× (proyecciones del estimador interno, no facturas medidas de LLM). Reprodúcelos con: `npx bla-agents benchmark`.

| Artefacto objetivo | Exposición antes → después | Nodos de obligación antes → después | Tokens modelados antes → después | Multiplicador de tokens | Equivalencia en tiempo de ejecución |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Cálculo de panoramización de sonido DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Superado |
| **2. Puente de portapapeles de Notion Electron (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1,310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Superado |
| **3. Validador de licencias y criptografía empresarial** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Superado |
| **4. Núcleo criptográfico WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Superado |
| **5. Binario nativo ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Superado |
| **6. Base de datos SQLite local de derechos (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Superado |
| **7. Modelo de IA periférica propietario (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Superado |
| **8. Bytecode Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Superado |
| **9. PropertyList de paquete Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Superado |
| **10. Ensamblado administrado CLR de .NET (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Superado |
| **11. Módulo Erlang/OTP BEAM (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Superado |
| **12. Bytecode de contrato EVM (metadatos Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Superado |
| **13. Captura de red libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Superado |
| **14. Módulo de texto NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Superado |
| **15. Tabla de cadenas de derechos JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Superado |
| **16. Metadatos de modelo GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Superado |

### Sobrecarga de ingeniería (medida)

En un fixture de JS de 21 módulos (61,142 B de código fuente), un benchmark A/B intercalado (PR [#344](https://github.com/qybaihe/bla/pull/344)) redujo el tiempo de compilación p50 en un 36.3% con `bankrupt` (2,169.73 → 1,381.48 ms) y en un 35.9% con `balanced` (981.79 → 628.92 ms), con una salida idéntica byte a byte. El inicio + la ejecución del proceso midieron 52.5 ms sin proteger frente a 64.6 ms con `balanced` (ratio pareado de 1.16×) y 63.9 ms con `bankrupt` (1.32×): alrededor de 11–12 ms de costo único de preámbulo por proceso CLI de corta duración. El tamaño del artefacto emitido fue de 5,000,060 B (81.8×). La CI ejecuta 249 archivos de pruebas (1,725+ pruebas) en Ubuntu (Node 22.23.4 & 24), macOS (Node 24) y Windows (Node 24). Reproduce las cifras de compilación con:

```bash
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
```

### Evaluación Red-Blue con agentes de caja negra y línea base de agentes reales

En una evaluación de dos rondas (PR [#345](https://github.com/qybaihe/bla/pull/345)), cuatro agentes red team independientes de caja negra atacaron tres objetivos propios protegidos (Node CJS, ESM+WASM, Python). La ronda 1 recuperó todos los secretos y eliminó el 97.6%–99.98% del escudo; tras las correcciones, la ronda 2 (semillas nuevas) bloqueó:

- **Fijación del byte bajo de la semilla JS / cambios en bits altos (8..31):** 0/24 recuperaciones de claves secretas (datos corruptos o URL señuelo).
- **Banderas de depuración/precarga** (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): fallo cerrado (código de salida 1).
- **Hooks `Proxy` de `fs` desde un wrapper ESM externo:** detectados mediante `util.types.isProxy` nativo.
- **Búsqueda grep de secretos en texto plano en Python y eliminación del autosellado/calentamiento:** sin claves secretas en texto plano; borrar o anular el autosellado/calentamiento provoca un fallo cerrado.
- **Eliminación por prefijo de secciones personalizadas WASM `bla.*`/`enclave.*`:** nombres de sección comunes derivados de la semilla; eliminar secciones activa el hash del artefacto hermano.
- **Manipulación ingenua de un solo archivo o de archivos hermanos:** fallo cerrado por discrepancia del hash SHA-256.

**Techo de caja blanca:** un atacante sistemático que pliegue por completo la semilla en tiempo de ejecución intacta mediante constant-folding, recalcule los sellos SHA-256 en banda sin clave o intercepte `Module.prototype._compile` en memoria (`node -e`) aún puede retirar la capa del lado del cliente (~99% de los bytes inyectados). Mantén las claves de firma reales y las claves secretas más críticas en un servidor. En un estudio independiente con un agente de shell sobre BLA v3.6.0 (issue [#319](https://github.com/qybaihe/bla/issues/319), 3 ejecuciones por objetivo), los tokens de entrada medianos crecieron entre 1.86× y 3.58× en los 4 objetivos que superaron el umbral de puntuación predeterminado (1.18× en SQLite), y las 15 reconstrucciones protegidas superaron las 12/12 comprobaciones funcionales.

Detalles completos: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Informe empírico de REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Preguntas frecuentes (FAQ)

<details>
<summary><strong>¿Qué agentes pueden usar BLA?</strong></summary>

Cualquier agente que admita servidores MCP locales o flujos de trabajo con `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code y GitHub Copilot CLI). Ejecuta `npx bla-agents setup`.

</details>

<details>
<summary><strong>¿BLA ralentiza mi aplicación o cambia su salida en tiempo de ejecución?</strong></summary>

Los bucles críticos de negocio no se ven afectados: los rompedores de presupuesto se sitúan tras predicados opacos en $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) y metadatos inertes, y los 16 objetivos del benchmark preservan la equivalencia de entrada/salida del 100%. Los procesos CLI de corta duración pagan un costo único de inicio/análisis del preámbulo (inicio de proceso medido de 1.16×–1.32× en un fixture de JS de 21 módulos).

</details>

<details>
<summary><strong>¿Necesito tener instalados Hopper, Ghidra, IDA o WABT?</strong></summary>

No. Los 26 escudos de formato están integrados directamente en `bla-agents` sin dependencias externas.

</details>

<details>
<summary><strong>¿BLA sube mi código fuente o mis binarios a algún lugar?</strong></summary>

Nunca. Todas las operaciones se ejecutan 100% en local en tu máquina.

</details>

<a id="documentation"></a>

## Documentación

- [Instalación y configuración de agentes](../installation.md)
- [CLI y catálogo de las 31 herramientas MCP](../cli-and-mcp.md)
- [Matriz técnica de defensa Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Informe empírico de REA y evaluación Red-Blue](../redteam/empirical-rea-validation.md)
- [Aviso legal](../../DISCLAIMER.md) · [Licencia MIT](../../LICENSE)

## Historial de estrellas

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) dibuja el crecimiento de estrellas de GitHub de [`qybaihe/bla`](https://github.com/qybaihe/bla). La imagen se guarda en caché cerca de un día y no es un conteo por segundo. Ábrela para ver el historial completo.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Gráfico del historial de estrellas del repositorio qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
