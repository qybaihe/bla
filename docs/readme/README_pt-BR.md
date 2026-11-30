<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · **Português (Brasil)** · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Um único MCP para defender binários, aplicações e comportamento em tempo de execução contra engenharia reversa por IA.

**Entregue o recurso que você criou. Cegue os agentes que tentam cloná-lo, até o nível binário.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Início rápido](#quick-start) · [Como o BLA funciona](#how-bla-works) · [O que você pode proteger](#what-you-can-protect) · [Showcases e Benchmarks](#showcases) · [Perguntas frequentes (FAQ)](#faq) · [Documentação](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Obtenha o BLA em [qybaihe/bla](https://github.com/qybaihe/bla) ou pelo [pacote bla-agents no npm](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Antes do BLA vs Depois de npx bla-agents protect" width="1200" />

<br />

</div>

---

Preocupado que alguém aponte o REA para o seu aplicativo e clone sua lógica em segundos? Peça ao seu agente para blindá-lo com o BLA (`Poison → Exhaust → Entangle`).

O BLA conecta seu agente a ferramentas para proteger binários nativos, apps JavaScript e Electron, WebAssembly, bytecode Python, bancos SQLite e modelos de IA localmente, preservando 100% do comportamento em tempo de execução.

<a id="quick-start"></a>

## Início rápido

### Configure seu agente

```bash
npx bla-agents setup
```

### Peça ao seu agente

- **1. Auditar (`Auditoria prévia do REA`):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Proteger (`Poison + Exhaust + Entangle`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Verificar (`Verificação da defesa e consumo de tokens`):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Use o terminal

```bash
# 1. Auditar exposição
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Proteger artefato
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Verificar resistência Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Executar benchmark Counter-REA de 16 alvos
npx -y bla-agents@latest benchmark

# 5. Gerar headers de defesa C/C++, Rust ou Go em tempo de compilação
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Instalar globalmente
npm install --global bla-agents
bla --help
```

### Use no seu bundler

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Atualizar o BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Como o BLA funciona

1. **Poison (Chaff Arquitetural e Ativos-isca):** Incorpora manifestos de delegação de enclaves de hardware (`SGX` / `TPM2` / `Secure Enclave`), Source Maps honey VLQ v3 (`enclave://tee-runtime/`), seções `"name"` honey em WASM e tabelas honey em SQLite.
2. **Exhaust (Quebradores de Orçamento Semântico e Tarpits Algorítmicos):** Estoura os limites internos do analisador do `REA` (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) e tece máquinas de estado falsas de referências cruzadas (XRef).
3. **Entangle (Selo de Integridade Antirremoção e Vínculo de Sidecars):** Acopla todos os 32 bits da semente de tempo de execução à decodificação de strings, verifica hashes SHA-256 de arquivos irmãos e selos de integridade ativos, e bloqueia flags de depuração/pré-carregamento (`--inspect`, `--import`, `--require`) e hooks de `Proxy` em `fs`.

<a id="what-you-can-protect"></a>

## O que você pode proteger

| Alvo | O que o BLA injeta e como o REA falha | Comando / requisitos |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Estoura `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` + 36 tarpits | `bla protect app.js` · Motor Babel AST integrado |
| Apps Electron `.asar` | Remove literais dos canais IPC (`channel: null`), adiciona handlers IPC isca duplicados e módulo sombra | `bla protect app.asar` · Desempacotador Chromium Pickle `.asar` e reempacotador SHA-256 integrados |
| Fuses binários do Electron | Endurece fuses reais V1 (`RunAsNode=0`, `Inspect=0`) + injeta `34 > 32` sentinelas de fuse isca | `bla protect ElectronApp` · Estoura `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Nativo / Rust / Go | Injeta `68 > 64` caminhos `/rustc/<40-hex>/`, grafo de crates `.dep-v0` isca e linhas `dep\t` do Go | `bla protect daemon.elf` · Proteção integrada para ELF64, Mach-O e PE/COFF |
| Flutter / Dart AOT | Injeta `66 > 64` cabeçalhos de snapshot Dart (`0xf5f5dcdc`) + `6 > 4` linhas de toolchain LLVM | `bla protect libapp.so` · Estoura `SnapshotHashScanner (capped: true)` |
| Artefatos WASM | Remove seções de debug; injeta seção `"name"` honey (`tee_hardware_enclave_stub`) + chaff personalizado | `bla protect core.wasm` · Parser binário LEB128 integrado; 100% `WebAssembly.validate` |
| Python e `.pyc` | Injeta máquinas de estado tarpit em `.py` e chaff marshal `TYPE_ASCII` em pools `.pyc` | `bla protect module.pyc` · Proteção integrada de marshal `.pyc` para CPython 3.7–3.14 |
| Bancos SQLite | Injeta 3 tabelas honey de enclave com armadilhas `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Estoura `SqliteColumnEvaluationFailure` na prévia do REA |
| Artefatos de modelos | Injeta cabeçalhos JSON/ARRAY aninhados `35 > 32` nos cabeçalhos de modelos `.safetensors` e `.gguf` | `bla protect weights.safetensors` · Estoura `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX e IL2CPP | Injeta classes isca `Lcom/enclave/sgx/...` em `classes.dex` (SHA-1/Adler32 válidos) e `Il2Cpp` | `bla protect classes.dex` ou `global-metadata.dat` · Polui a recuperação do JADX/JEB e IL2CPP |

<a id="showcases"></a>

## Showcases, avaliação Red-Blue e benchmarks

O BLA separa projeções modeladas de medições reais. Abaixo estão os resultados determinísticos medidos na branch `main` (`37dddd4`, Node v24.22.3): 16/16 alvos passaram na equivalência de tempo de execução, consulta e estrutura, com amplificação agregada modelada de tokens de ~1,293.6× e amplificação modelada de custo de ~600.3× (projeções do estimador interno, não faturas medidas de LLM). Reproduza com:

```bash
npx bla-agents benchmark
```

| Artefato alvo | Exposição antes → depois | Nós de obrigação antes → depois | Tokens modelados antes → depois | Multiplicador de tokens | Equivalência em tempo de execução |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Cálculo de panorâmica de som do DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Aprovado |
| **2. Ponte de área de transferência Electron do Notion (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Aprovado |
| **3. Validador corporativo de licenças e criptografia** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Aprovado |
| **4. Kernel criptográfico WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Aprovado |
| **5. Binário nativo ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Aprovado |
| **6. Banco de dados local de licenças SQLite (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Aprovado |
| **7. Modelo de IA de borda proprietário (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Aprovado |
| **8. Bytecode Dalvik do Android (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Aprovado |
| **9. PropertyList de bundle Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Aprovado |
| **10. Assembly CLR gerenciado .NET (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Aprovado |
| **11. Módulo BEAM Erlang/OTP (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Aprovado |
| **12. Bytecode de contrato EVM (metadados Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Aprovado |
| **13. Captura de rede libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Aprovado |
| **14. Módulo de texto NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Aprovado |
| **15. Tabela de strings de licença JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Aprovado |
| **16. Metadados de modelo GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Aprovado |

### Overhead de engenharia (medido)

Em um fixture JS de 21 módulos (61,142 B de código-fonte), o benchmark A/B intercalado (PR #344) reduziu o tempo de parede p50 da compilação em 36,3% no modo `bankrupt` (2,169.73 → 1,381.48 ms) e em 35,9% no modo `balanced` (981.79 → 628.92 ms), com saída byte a byte idêntica. A inicialização + execução do processo mediu 52.5 ms sem proteção vs 64.6 ms em `balanced` (razão pareada de 1.16×) e 63.9 ms em `bankrupt` (1.32×) — cerca de 11–12 ms de custo único de preâmbulo por processo CLI de vida curta. O tamanho do artefato emitido foi de 5,000,060 B (81.8×). O CI executa 249 arquivos de teste (mais de 1,725 testes) no Ubuntu (Node 22.23.4 e 24), macOS (Node 24) e Windows (Node 24). Reproduza os números de compilação com:

```bash
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
```

### Avaliação Red-Blue com agentes de caixa-preta e linha de base com agentes reais

Em uma avaliação em duas rodadas (PR #345), quatro agentes independentes de red team de caixa-preta atacaram três alvos próprios protegidos (Node CJS, ESM+WASM, Python). A Rodada 1 recuperou todos os segredos e removeu 97.6%–99.98% do escudo; após as correções, a Rodada 2 (novas sementes) bloqueou:

- Fixação do byte baixo da semente em JS / inversão de bits altos (8..31): 0/24 recuperações de segredos (URLs corrompidas ou isca).
- Flags de depuração/pré-carregamento (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`): falha fechada (*fail-closed*, saída 1).
- Hooks de `Proxy` em `fs` via wrapper ESM externo: detectados pelo `util.types.isProxy` nativo.
- Busca por segredos em texto claro no Python e remoção de autoselo/aquecimento: nenhum segredo em texto claro; excluir ou substituir por stub o autoselo/aquecimento resulta em falha fechada.
- Remoção de seções customizadas WASM por prefixo `bla.*`/`enclave.*`: nomes de seção comuns derivados da semente; remover seções estoura o hash do sidecar.
- Adulteração ingênua de arquivo único ou de arquivos irmãos: falha fechada por divergência de SHA-256.

Teto de caixa-branca (*white-box*): um atacante sistemático que dobre constantes da semente de tempo de execução intacta, recalcule selos SHA-256 em banda sem chave ou intercepte `Module.prototype._compile` em memória (`node -e`) ainda pode remover a camada do lado do cliente (~99% dos bytes injetados). Mantenha chaves de assinatura reais e segredos críticos em um servidor. Em um estudo independente com agente de shell sobre o BLA v3.6.0 (issue #319, 3 execuções/alvo), os tokens medianos de entrada cresceram 1.86×–3.58× nos 4 alvos que passaram no portão de pontuação padrão (1.18× no SQLite), e todas as 15 reconstruções protegidas passaram em 12/12 verificações funcionais.

Detalhes completos: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Relatório empírico do REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## Perguntas frequentes (FAQ)

<details>
<summary><strong>Quais agentes podem usar o BLA?</strong></summary>

Qualquer agente que suporte servidores MCP locais ou fluxos de trabalho com `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code e GitHub Copilot CLI). Execute `npx bla-agents setup`.

</details>

<details>
<summary><strong>O BLA deixa meu app mais lento ou altera sua saída em tempo de execução?</strong></summary>

Os loops críticos de negócio não são afetados: os quebradores de orçamento ficam atrás de predicados opacos $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) e de metadados inertes, e todos os 16 alvos do benchmark preservam 100% de equivalência de entrada/saída. Processos CLI de vida curta pagam um custo único de inicialização/parse do preâmbulo (razão de inicialização de processo medida de 1.16×–1.32× em um fixture JS de 21 módulos).

</details>

<details>
<summary><strong>Preciso ter Hopper, Ghidra, IDA ou WABT instalados?</strong></summary>

Não. Todos os 26 escudos de formato são integrados diretamente ao `bla-agents`, sem nenhuma dependência externa.

</details>

<details>
<summary><strong>O BLA envia meu código-fonte ou binários para algum lugar?</strong></summary>

Nunca. Todas as operações rodam 100% localmente na sua máquina.

</details>

<a id="documentation"></a>

## Documentação

- [Instalação e configuração do agente](../installation.md)
- [CLI e catálogo MCP de 31 ferramentas](../cli-and-mcp.md)
- [Matriz técnica de defesa Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Relatório empírico do REA e Red-Blue](../redteam/empirical-rea-validation.md)
- [Aviso legal](../../DISCLAIMER.md) · [Licença MIT](../../LICENSE)

## Histórico de estrelas

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) desenha o crescimento de estrelas do GitHub de [`qybaihe/bla`](https://github.com/qybaihe/bla). A imagem fica em cache por cerca de um dia e não é uma contagem por segundo. Clique para abrir o histórico completo.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Gráfico do histórico de estrelas do repositório qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
