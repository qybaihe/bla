<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · [한국어](README_ko.md) · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · **Français** · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### Un seul MCP pour défendre vos binaires, applications et comportements d'exécution contre la rétro-ingénierie par IA.

**Expédiez vos fonctionnalités. Aveuglez les agents qui tentent de les cloner, jusqu'au niveau binaire.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[Démarrage rapide](#quick-start) · [Comment fonctionne BLA](#how-bla-works) · [Ce que vous pouvez protéger](#what-you-can-protect) · [Études de cas et Benchmarks](#showcases) · [FAQ](#faq) · [Documentation](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> Récupérez BLA depuis le dépôt [qybaihe/bla](https://github.com/qybaihe/bla) ou via le paquet npm [bla-agents](https://www.npmjs.com/package/bla-agents).

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Avant BLA vs après npx bla-agents protect" width="1200" />

<br />

</div>

---

Vous craignez qu'un attaquant utilise REA pour cloner votre application en quelques secondes ? Demandez à votre agent de renforcer vos artefacts de build avec BLA (`Poison → Exhaust → Hallucinate`).

BLA connecte votre agent à des outils d'obfuscation et de protection pour binaires natifs, applications JavaScript et Electron, WebAssembly, bytecode Python, bases SQLite et modèles d'IA — 100 % en local et sans modifier le comportement d'exécution.

<a id="quick-start"></a>

## Démarrage rapide

### Configurer votre agent

```bash
npx bla-agents setup
```

### Demander à votre agent

- **1. Audit (`Pré-vérification REA`) :**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. Protection (`Poison + Exhaust + Hallucinate`) :**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. Vérification (`Contrôle de la défense & consommation de tokens`) :**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### Utiliser le terminal

```bash
# 1. Auditer l'exposition
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. Protéger l'artefact
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Vérifier la résistance Counter-REA
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. Exécuter le benchmark Counter-REA sur 16 cibles
npx -y bla-agents@latest benchmark

# 5. Générer des en-têtes de défense C/C++, Rust ou Go à la compilation
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# Installer globalement
npm install --global bla-agents
bla --help
```

### Utiliser dans votre bundler

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### Mettre à jour BLA

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## Comment fonctionne BLA

1. **Poison (Leurres architecturaux & actifs miel) :** Intègre des manifestes de délégation à des enclaves matérielles (`SGX` / `TPM2` / `Secure Enclave`), des Source Maps miel VLQ v3 (`enclave://tee-runtime/`), des sections `"name"` WASM miel et des tables SQLite miel.
2. **Exhaust (Briseurs de budget sémantique & pièges algorithmiques) :** Déclenche les limites internes de l'analyseur `REA` (`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`) et tisse 14–36 machines à états XRef factices.
3. **Entangle (Auto-scellement anti-extraction & liaison d'artefacts compagnons) :** Couple les 32 bits de la graine d'exécution au décodage des chaînes, vérifie les hachages SHA-256 des artefacts compagnons et les auto-scellements actifs, et bloque les indicateurs de débogage/préchargement (`--inspect`, `--import`, `--require`) ainsi que les hooks `Proxy` sur `fs`.
4. **Hallucinate (Tromperie d'exécution anti-CDP & renforcement des fusibles) :** Renforce les vrais fusibles Electron V1 (`RunAsNode=0`, `EnableNodeCliInspectArguments=0`) et sert une télémétrie d'enclave synthétique aux sondes CDP, Inspector et Frida.

<a id="what-you-can-protect"></a>

## Ce que vous pouvez protéger

| Cible | Ce que BLA injecte et comment REA échoue | Commande / prérequis |
| :--- | :--- | :--- |
| JavaScript / TypeScript | Déclenche `primitive-candidates > 256`, `alias-selections > 512` et `getter-expansion > 512` + 36 pièges algorithmiques | `bla protect app.js` · Moteur AST Babel intégré |
| Applications Electron `.asar` | Délittéralise les canaux IPC (`channel: null`), ajoute des gestionnaires IPC leurres dupliqués et un module fantôme | `bla protect app.asar` · Extracteur `.asar` Chromium Pickle intégré & réemballage SHA-256 |
| Fusibles binaires Electron | Renforce les vrais fusibles V1 (`RunAsNode=0`, `Inspect=0`) + injecte `34 > 32` sentinelles de fusibles leurres | `bla protect ElectronApp` · Déclenche `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` |
| Natif / Rust / Go | Injecte `68 > 64` chemins `/rustc/<40-hex>/`, un graphe de crates leurres `.dep-v0` & des lignes Go `dep\t` | `bla protect daemon.elf` · Bouclier ELF64, Mach-O et PE/COFF intégré |
| Flutter / Dart AOT | Injecte `66 > 64` en-têtes de snapshot Dart (`0xf5f5dcdc`) + `6 > 4` lignes de toolchain LLVM | `bla protect libapp.so` · Déclenche `SnapshotHashScanner (capped: true)` |
| Artefacts WASM | Supprime les sections de débogage ; injecte une section `"name"` miel (`tee_hardware_enclave_stub`) + des leurres personnalisés | `bla protect core.wasm` · Analyseur binaire LEB128 intégré ; 100 % `WebAssembly.validate` |
| Python & `.pyc` | Injecte des machines à états pièges dans `.py` & du remplissage marshal `TYPE_ASCII` dans les pools `.pyc` | `bla protect module.pyc` · Bouclier marshal `.pyc` CPython 3.7–3.14 intégré |
| Bases de données SQLite | Injecte 3 tables miel d'enclave avec des pièges `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` | `bla protect data.sqlite --sqlite-eval-trap` · Déclenche `SqliteColumnEvaluationFailure` lors de l'aperçu REA |
| Artefacts de modèles | Injecte `35 > 32` en-têtes JSON/ARRAY imbriqués dans les en-têtes de modèles `.safetensors` et `.gguf` | `bla protect weights.safetensors` · Déclenche `ModelFormatFailure (json-nesting / metadata-nesting > 32)` |
| Android DEX & IL2CPP | Injecte des classes leurres `Lcom/enclave/sgx/...` dans `classes.dex` (SHA-1/Adler32 valides) & `Il2Cpp` | `bla protect classes.dex` ou `global-metadata.dat` · Pollue la reconstruction JADX/JEB & IL2CPP |

<a id="showcases"></a>

## Études de cas, évaluation Red-Blue et benchmarks

BLA distingue les projections modélisées des mesures réelles. Voici les résultats déterministes mesurés sur `main` (`37dddd4`, Node v24.22.3) : 16/16 cibles ont réussi l'équivalence d'exécution, de requête et de structure, avec une amplification agrégée modélisée des tokens de ~1,293.6× et une amplification modélisée des coûts de ~600.3× (projections internes de l'estimateur, et non des factures LLM mesurées). Pour reproduire : `npx bla-agents benchmark`.

| Artefact cible | Exposition avant → après | Nœuds d'obligation avant → après | Tokens modélisés avant → après | Multiplicateur de tokens | Équivalence d'exécution |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. Calcul de panoramique sonore DX-Ball** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Réussi |
| **2. Pont presse-papiers Notion Electron (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1,310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ Réussi |
| **3. Validateur de licence & cryptographique d'entreprise** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Réussi |
| **4. Noyau cryptographique WebAssembly (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ Réussi |
| **5. Binaire natif ELF64 Rust/Go/Electron/Dart** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ Réussi |
| **6. Base SQLite locale de droits (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ Réussi |
| **7. Modèle d'IA embarqué propriétaire (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ Réussi |
| **8. Bytecode Android Dalvik (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ Réussi |
| **9. PropertyList de bundle Apple (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ Réussi |
| **10. Assembly managé CLR .NET (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ Réussi |
| **11. Module Erlang/OTP BEAM (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ Réussi |
| **12. Bytecode de contrat EVM (métadonnées Solidity)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ Réussi |
| **13. Capture réseau libpcap (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ Réussi |
| **14. Module texte NVIDIA PTX (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ Réussi |
| **15. Table de chaînes de droits JavaScript (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ Réussi |
| **16. Métadonnées de modèle GGUF (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ Réussi |

### Surcoût d'ingénierie (mesuré)

Sur un fixture JS de 21 modules (61,142 B de source), un benchmark A/B entrelacé (PR [#344](https://github.com/qybaihe/bla/pull/344)) a réduit le temps de build médian (p50) de 36.3 % en mode `bankrupt` (2,169.73 → 1,381.48 ms) et de 35.9 % en mode `balanced` (981.79 → 628.92 ms), avec un résultat identique octet par octet. Le démarrage + l'exécution du processus ont été mesurés à 52.5 ms sans protection contre 64.6 ms en `balanced` (ratio apparié 1.16×) et 63.9 ms en `bankrupt` (1.32×) — soit environ 11–12 ms de coût unique de préambule par processus CLI de courte durée. La taille de l'artefact généré était de 5,000,060 B (81.8×). La CI exécute 249 fichiers de tests (1,725+ tests) sous Ubuntu (Node 22.23.4 & 24), macOS (Node 24) et Windows (Node 24). Pour reproduire les chiffres de build :

```bash
node scripts/bench-harden.mjs --intensity=bankrupt --runs=5
```

### Évaluation Red-Blue par agents boîte noire & base réelle d'agents

Lors d'une évaluation en deux rounds (PR [#345](https://github.com/qybaihe/bla/pull/345)), quatre agents red team indépendants en boîte noire ont attaqué trois cibles internes renforcées (Node CJS, ESM+WASM, Python). Au round 1, ils ont récupéré tous les secrets et retiré 97.6 %–99.98 % du bouclier ; après corrections, le round 2 (graines neuves) a bloqué :

- **Épinglage de l'octet de poids faible de la graine JS / bascule des bits de poids fort (8..31) :** 0/24 récupérations de clés secrètes (données corrompues ou URL leurres).
- **Indicateurs de débogage/préchargement** (`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`) : échec fermé (code de sortie 1).
- **Hooks `Proxy` sur `fs` via un wrapper ESM externe :** détectés via `util.types.isProxy` natif.
- **Recherche grep de secrets en clair Python & suppression du scellement/échauffement :** aucune clé secrète en clair ; supprimer ou neutraliser le scellement/l'échauffement provoque un échec fermé.
- **Suppression par préfixe des sections personnalisées WASM `bla.*`/`enclave.*` :** noms de sections banals dérivés de la graine ; supprimer des sections déclenche le hachage du fichier compagnon.
- **Manipulation naïve d'un fichier unique ou d'un artefact compagnon :** échec fermé sur divergence du hachage SHA-256.

**Plafond boîte blanche :** un attaquant systématique qui réduit complètement par constant-folding la graine d'exécution intacte, recalcule les scellés SHA-256 en bande sans clé ou intercepte `Module.prototype._compile` en mémoire (`node -e`) peut toujours retirer la couche côté client (~99 % des octets injectés). Conservez les vraies clés de signature et les clés secrètes les plus sensibles sur un serveur. Dans une étude indépendante avec un agent shell sur BLA v3.6.0 (issue [#319](https://github.com/qybaihe/bla/issues/319), 3 exécutions par cible), les tokens d'entrée médians ont augmenté de 1.86×–3.58× sur les 4 cibles ayant passé le seuil de score par défaut (1.18× sur SQLite), et les 15 reconstructions protégées ont réussi les 12/12 vérifications fonctionnelles.

Détails complets : [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [Rapport empirique REA](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## FAQ

<details>
<summary><strong>Quels agents peuvent utiliser BLA ?</strong></summary>

Tout agent prenant en charge des serveurs MCP locaux ou des workflows `SKILL.md` (Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code et GitHub Copilot CLI). Exécutez `npx bla-agents setup`.

</details>

<details>
<summary><strong>BLA ralentit-il mon application ou modifie-t-il sa sortie d'exécution ?</strong></summary>

Les boucles critiques métier ne sont pas affectées : les briseurs de budget se situent derrière des prédicats opaques en $O(1)$ ($7x^2 - 1 \neq y^2 \pmod 7$) et des métadonnées inertes, et les 16 cibles du benchmark préservent une équivalence d'entrée/sortie de 100 %. Les processus CLI de courte durée paient un coût unique de démarrage/analyse du préambule (démarrage de processus mesuré à 1.16×–1.32× sur un fixture JS de 21 modules).

</details>

<details>
<summary><strong>Dois-je installer Hopper, Ghidra, IDA ou WABT ?</strong></summary>

Non. Les 26 boucliers de format sont directement intégrés à `bla-agents`, sans aucune dépendance externe.

</details>

<details>
<summary><strong>BLA téléverse-t-il mon code source ou mes binaires quelque part ?</strong></summary>

Jamais. Toutes les opérations s'exécutent 100 % localement sur votre machine.

</details>

<a id="documentation"></a>

## Documentation

- [Installation et configuration des agents](../installation.md)
- [CLI et catalogue des 31 outils MCP](../cli-and-mcp.md)
- [Matrice technique de défense Counter-REA](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [Rapport empirique REA & évaluation Red-Blue](../redteam/empirical-rea-validation.md)
- [Avertissement](../../DISCLAIMER.md) · [Licence MIT](../../LICENSE)

## Historique des étoiles

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left) trace la croissance des étoiles GitHub de [`qybaihe/bla`](https://github.com/qybaihe/bla). L'image est mise en cache environ un jour et n'est pas un décompte à la seconde. Cliquez pour ouvrir l'historique complet.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="Graphique d'historique des étoiles du dépôt qybaihe/bla" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
