<div align="center">

[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · **한국어** · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md)

# BLA: Blind LLM Agents

### 바이너리, 애플리케이션, 런타임 동작을 AI 리버스 엔지니어링으로부터 방어하는 단일 MCP 및 CLI 실드.

**직접 만든 핵심 기능을 보호하세요. 바이너리 레벨에서 복제를 시도하는 AI 에이전트를 무력화합니다.**

[![npm version](https://img.shields.io/badge/npm-bla--agents-2563eb?style=flat-square&logo=npm)](https://www.npmjs.com/package/bla-agents)
[![MCP tool catalog](https://img.shields.io/badge/MCP-tool_catalog-3b82f6?style=flat-square)](../cli-and-mcp.md)
[![Node.js requirements](https://img.shields.io/badge/Node.js-%5E22.23.4_%7C%7C_%3E%3D24-0284c7?style=flat-square&logo=nodedotjs&logoColor=white)](#what-you-can-protect)
[![Counter-REA Verified](https://img.shields.io/badge/Counter--REA-BLUE_SHIELD-1d4ed8?style=flat-square)](#showcases)
[![MIT license](https://img.shields.io/badge/license-MIT-38bdf8?style=flat-square)](../../LICENSE)

[빠른 시작](#quick-start) · [BLA 작동 방식](#how-bla-works) · [보호 가능한 대상](#what-you-can-protect) · [쇼케이스 및 벤치마크](#showcases) · [자주 묻는 질문 (FAQ)](#faq) · [문서](#documentation)

<code>npx bla-agents setup</code> · <code>npx bla-agents defend ./dist --manifest</code>

</div>

> [!IMPORTANT]
> [qybaihe/bla](https://github.com/qybaihe/bla) 저장소 또는 [bla-agents npm 패키지](https://www.npmjs.com/package/bla-agents)에서 BLA를 받으세요.

<div align="center">

<br />

<img src="../assets/bla-vs-rea-showcase.svg" alt="Before BLA vs After npx bla-agents protect" width="1200" />

<br />

</div>

---

REA나 코딩 에이전트가 배포된 앱을 분석해 몇 초 만에 핵심 로직을 복제하는 것이 걱정되시나요? 에이전트에게 BLA(`Poison → Exhaust → Hallucinate`)로 빌드를 보호하도록 지시하세요. 소스 코드 수정 없이 노출도를 감사하고, 엔클레이브 채프와 알고리즘 타르핏을 주입하여 자동 재구성을 차단합니다.

BLA는 네이티브 바이너리, JavaScript 및 Electron 앱, WebAssembly, Python 바이트코드, SQLite 데이터베이스, AI 모델, 모바일 패키지를 보호하는 도구를 에이전트에 연결합니다. 모든 보호 작업은 로컬에서 실행되며 원래의 런타임 동작을 100% 유지합니다.

<a id="quick-start"></a>

## 빠른 시작

### 에이전트 설정

```bash
npx bla-agents setup
```

### 에이전트에게 요청하기

- **1. 감사 (REA 사전 감사):**
  ```text
  Audit my ./dist directory against REA, show me every exposed module and IPC channel, and estimate how much it would cost Claude to reconstruct it.
  ```
- **2. 보호 (`Poison + Exhaust + Hallucinate`):**
  ```text
  Protect ./dist/app.asar with BLA at bankrupt intensity, inject enclave chaff and algorithmic tarpits, and output to ./dist/app.shielded.asar.
  ```
- **3. 검증 (방어 효과 및 토큰 소모 검증):**
  ```text
  Verify ./dist/app.shielded.asar against the original ./dist/app.asar and confirm that REA's examination degrades to limited status.
  ```

### 터미널에서 사용하기

```bash
# 1. 노출도 감사
npx -y bla-agents@latest audit /absolute/path/to/app --json

# 2. 빌드 산출물 보호
npx -y bla-agents@latest protect /absolute/path/to/app -o /absolute/path/to/app.shielded --intensity bankrupt

# 3. Counter-REA 저항성 검증
npx -y bla-agents@latest verify /absolute/path/to/app.shielded /absolute/path/to/app

# 4. 16개 대상 Counter-REA 벤치마크 실행
npx -y bla-agents@latest benchmark

# 5. 컴파일 시 C/C++, Rust, Go 방어 헤더 생성
npx -y bla-agents@latest emit-headers --lang c -o ./include/bla_shield.h

# 전역 설치
npm install --global bla-agents
bla --help
```

### 번들러에서 사용하기

```typescript
import { defineConfig } from "vite";
import { blaVitePlugin } from "bla-agents/bundler";

export default defineConfig({
  plugins: [blaVitePlugin({ intensity: "bankrupt", honeySourceMap: true })],
});
```

### BLA 업데이트

```bash
bla update
npx bla-agents@latest setup
```

<a id="how-bla-works"></a>

## BLA 작동 방식

1. **Poison (아키텍처 레벨의 채프와 허니 자산):** 하드웨어 엔클리브 위임 매니페스트(`SGX` / `TPM2` / `Secure Enclave`), VLQ v3 허니 Source Map, 허니 WASM `"name"` 섹션, 허니 SQLite 테이블을 삽입합니다.
2. **Exhaust (의미론적 예산 파괴자와 알고리즘 타르핏):** `REA` 분석기의 기본 한도(`primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512`, `primitive-bytes > 1 MiB`, `maximum_rustc_hashes > 64`, `maximumSentinelsPerSlice > 32`)를 초과시키고, 가짜 교차 참조 상태 기계를 직조합니다.
3. **Entangle (스트립 방지 셀프 실과 사이드카 바인딩):** 런타임 시드의 모든 32비트를 문자열 디코딩에 결합하고, 형제 파일의 SHA-256 해시와 라이브 셀프 실을 검증하며, 디버그/프리로드 플래그(`--inspect`, `--import`, `--require`)와 `fs` Proxy 훅을 차단합니다.

<a id="what-you-can-protect"></a>

## 보호 가능한 대상

| 대상 | BLA가 주입하는 내용과 REA의 실패 방식 | 명령 / 요구 사항 |
| :--- | :--- | :--- |
| JavaScript / TypeScript | `primitive-candidates > 256`, `alias-selections > 512`, `getter-expansion > 512` 및 36개의 타르핏 유발 | `bla protect app.js` · 내장 Babel AST 엔진 |
| Electron `.asar` 앱 | IPC 채널의 리터럴 표현 제거(`channel: null`), 중복 디코이 IPC 핸들러 및 섀도 모듈 추가 | `bla protect app.asar` · 내장 Chromium Pickle `.asar` 언팩커 및 SHA-256 리패커 |
| Electron 바이너리 퓨즈 | 실제 V1 퓨즈 강화(`RunAsNode=0`, `Inspect=0`) 및 `34 > 32`개의 디코이 퓨즈 센티넬 주입 | `bla protect ElectronApp` · `ElectronFuseResourceFailure (maximumSentinelsPerSlice = 32)` 유발 |
| Native / Rust / Go | `68 > 64`개의 `/rustc/<40-hex>/` 경로, 디코이 `.dep-v0` 크레이트 그래프 및 Go `dep\t` 라인 주입 | `bla protect daemon.elf` · 내장 ELF64, Mach-O, PE/COFF 실드 |
| Flutter / Dart AOT | `66 > 64`개의 Dart 스냅숏 헤더(`0xf5f5dcdc`) 및 `6 > 4`개의 LLVM 툴체인 라인 주입 | `bla protect libapp.so` · `SnapshotHashScanner (capped: true)` 유발 |
| WASM 산출물 | 디버그 섹션 제거, 허니 `"name"` 섹션(`tee_hardware_enclave_stub`) 및 커스텀 채프 주입 | `bla protect core.wasm` · 내장 LEB128 바이너리 파서, 100% `WebAssembly.validate` 통과 |
| Python 및 `.pyc` | `.py`에 Python 타르핏 상태 기계를 주입하고 `.pyc` 풀에 `TYPE_ASCII` 마셜 채프 주입 | `bla protect module.pyc` · 내장 CPython 3.7–3.14 `.pyc` 마셜 실드 |
| SQLite 데이터베이스 | `GENERATED ALWAYS AS (bla_enclave_unseal(...)) VIRTUAL` 트랩이 포함된 3개의 엔클리브 허니 테이블 주입 | `bla protect data.sqlite --sqlite-eval-trap` · REA 미리보기 시 `SqliteColumnEvaluationFailure` 유발 |
| 모델 산출물 | `.safetensors` 및 `.gguf` 모델 헤더에 `35 > 32` 단계의 중첩 JSON/ARRAY 헤더 주입 | `bla protect weights.safetensors` · `ModelFormatFailure (json-nesting / metadata-nesting > 32)` 유발 |
| Android DEX 및 IL2CPP | `classes.dex`(유효한 SHA-1/Adler32) 및 `Il2Cpp`에 `Lcom/enclave/sgx/...` 디코이 클래스 주입 | `bla protect classes.dex` 또는 `global-metadata.dat` · JADX/JEB 및 IL2CPP 복원 오염 |

<a id="showcases"></a>

## 쇼케이스, 레드블루 평가 및 벤치마크

BLA는 모델 추정치와 실측치를 명확히 구분합니다. 아래는 `main`(`37dddd4`, Node v24.22.3)에서 측정된 결정적 결과입니다. 16/16개 대상이 런타임/쿼리/구조 동등성을 통과했으며, 모델 추정 총 토큰 증폭 배율은 약 **1,293.6×**, 모델 추정 비용 증폭 배율은 약 **600.3×**입니다(내장 추정기의 투영값이며, 실제 청구된 LLM 요금이 아닙니다). `npx bla-agents benchmark`로 재현할 수 있습니다.

| 대상 산출물 | 노출 점수 (전 → 후) | 의무 노드 (전 → 후) | 모델 추정 토큰 (전 → 후) | 토큰 증폭 배율 | 런타임 동등성 |
| :--- | :---: | :---: | :--- | ---: | :---: |
| **1. DX-Ball 사운드 팬 계산** (`javascript`) | 84 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 통과 |
| **2. Notion Electron 클립보드 브리지 (.asar)** (`electron-asar`) | 98 → 2 | 9 → 1,310 | 9,132 → 23,125,000 | **2,532.3×** | ✅ 통과 |
| **3. 엔터프라이즈 라이선스 및 암호 검증기** (`javascript`) | 87 → 2 | 2 → 427 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 통과 |
| **4. WebAssembly 암호 커널 (.wasm)** (`wasm`) | 81 → 6 | 2 → 38 | 4,800 → 1,831,000 | **381.5×** | ✅ 통과 |
| **5. 네이티브 ELF64 Rust/Go/Electron/Dart 바이너리** (`native-elf`) | 81 → 2 | 8 → 56 | 35,222 → 3,718,600 | **105.6×** | ✅ 통과 |
| **6. 로컬 SQLite 권한 데이터베이스 (.sqlite)** (`sqlite`) | 81 → 9 | 2 → 36 | 10,568 → 1,611,335 | **152.5×** | ✅ 통과 |
| **7. 독점 엣지 AI 모델 (.safetensors)** (`model-safetensors`) | 81 → 6 | 2 → 38 | 4,800 → 1,808,590 | **376.8×** | ✅ 통과 |
| **8. Android Dalvik 바이트코드 (classes.dex)** (`android-dex`) | 81 → 7 | 10 → 144 | 8,900 → 13,443,668 | **1,510.5×** | ✅ 통과 |
| **9. Apple Bundle 속성 목록 (Info.plist)** (`apple-plist`) | 81 → 8 | 4 → 40 | 6,440 → 1,680,749 | **261.0×** | ✅ 통과 |
| **10. .NET 관리형 CLR 어셈블리 (.dll)** (`dotnet-managed`) | 81 → 6 | 12 → 44 | 8,900 → 2,014,652 | **226.4×** | ✅ 통과 |
| **11. Erlang/OTP BEAM 모듈 (.beam)** (`erlang-beam`) | 81 → 5 | 6 → 72 | 8,900 → 3,855,400 | **433.2×** | ✅ 통과 |
| **12. EVM 컨트랙트 바이트코드 (Solidity 메타데이터)** (`evm-bytecode`) | 81 → 6 | 4 → 36 | 6,440 → 1,779,400 | **276.3×** | ✅ 통과 |
| **13. libpcap 네트워크 캡처 (.pcap)** (`pcap-capture`) | 81 → 7 | 2 → 342 | 4,800 → 23,125,000 | **4,817.7×** | ✅ 통과 |
| **14. NVIDIA PTX 텍스트 모듈 (.ptx)** (`gpu-ptx`) | 81 → 7 | 2 → 256 | 4,800 → 23,106,985 | **4,814.0×** | ✅ 통과 |
| **15. JavaScript 권한 문자열 테이블 (.js)** (`javascript`) | 81 → 2 | 1 → 426 | 4,964 → 23,125,000 | **4,658.5×** | ✅ 통과 |
| **16. GGUF 모델 메타데이터 (.gguf)** (`model-gguf`) | 81 → 8 | 2 → 38 | 4,800 → 1,653,019 | **344.4×** | ✅ 통과 |

### 엔지니어링 오버헤드 (실측)

21개 모듈로 구성된 JS 픽스처(61,142 B 소스 코드)에서 인터리브 A/B 벤치마크(PR #344)를 수행한 결과, 빌드 p50 벽시계 시간이 `bankrupt`에서 36.3%(2,169.73 → 1,381.48 ms), `balanced`에서 35.9%(981.79 → 628.92 ms) 단축되었으며 출력은 바이트 단위로 동일했습니다. 프로세스 시작 + 실행 시간은 미보호 상태에서 52.5 ms, `balanced`에서 64.6 ms(쌍 비율 1.16×), `bankrupt`에서 63.9 ms(1.32×)로 측정되었습니다. 이는 수명이 짧은 CLI 프로세스당 약 11–12 ms의 일회성 프리앰블 비용에 해당합니다. 생성된 산출물 크기는 5,000,060 B(81.8×)였습니다. CI에서는 Ubuntu(Node 22.23.4 및 24), macOS(Node 24), Windows(Node 24)에서 249개의 테스트 파일(1,725+ 테스트)을 실행합니다. 빌드 수치는 `node scripts/bench-harden.mjs --intensity=bankrupt --runs=5`로 재현할 수 있습니다.

### 블랙박스 에이전트 레드블루 평가 및 실제 에이전트 베이스라인

2라운드 평가(PR #345)에서 4개의 독립적인 블랙박스 레드팀 에이전트가 보호된 3개의 퍼스트파티 대상(Node CJS, ESM+WASM, Python)을 공격했습니다. 1라운드에서는 모든 비밀이 복원되고 실드의 97.6%–99.98%가 제거되었습니다. 수정 후 2라운드(새로운 시드)에서는 다음 공격을 차단했습니다.

- **JS 하위 바이트 시드 고정 / 상위 비트(8..31) 반전:** 비밀 복원 0/24건(깨진 문자 또는 디코이 URL만 출력).
- **디버그/프리로드 플래그(`--inspect`, `--import`, `--require`, `-r`, `NODE_OPTIONS`):** 실패 폐쇄(fail-closed, 종료 코드 1).
- **외부 ESM 래퍼의 `fs` Proxy 훅:** 네이티브 `util.types.isProxy`를 통해 감지.
- **Python 평문 비밀 grep 및 셀프 실/워밍업 제거:** 평문 비밀 없음. 셀프 실/워밍업을 삭제하거나 스텁으로 대체하면 실패 폐쇄됩니다.
- **WASM `bla.*` / `enclave.*` 커스텀 섹션 접두사 제거:** 시드에서 파생된 일반적인 섹션 이름을 사용하며, 섹션을 제거하면 사이드카 해시가 불일치합니다.
- **단일 파일 또는 형제 파일의 단순한 변조:** SHA-256 불일치로 실패 폐쇄됩니다.

**화이트박스 한계:** 온전한 런타임 시드를 완전히 상수 폴드하거나, 대역 내 무키 SHA-256 실을 재계산하거나, 메모리에서 `Module.prototype._compile`(`node -e`)을 훅하는 체계적인 공격자는 여전히 클라이언트 측 계층(주입된 바이트의 약 99%)을 제거할 수 있습니다. 실제 서명 키와 핵심 비밀은 반드시 서버에 보관하세요. BLA v3.6.0에 대한 독립적인 셸 에이전트 연구(issue #319, 대상당 3회 실행)에서는 기본 점수 게이트를 통과한 4개 대상에서 입력 토큰 중앙값이 1.86×–3.58× 증가했고(SQLite는 1.18×), 15건의 보호된 재구성 모두 12/12 기능 검사를 통과했습니다.

자세한 내용: [README.md#empirical-results-vs-real-rea](../../README.md#empirical-results-vs-real-rea) · [REA 실증 보고서](../redteam/empirical-rea-validation.md).

<a id="faq"></a>

## 자주 묻는 질문 (FAQ)

<details>
<summary><strong>어떤 에이전트가 BLA를 사용할 수 있나요?</strong></summary>

로컬 MCP 서버 또는 `SKILL.md` 워크플로를 지원하는 모든 에이전트(Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Google Antigravity, OpenCode, VS Code, GitHub Copilot CLI)에서 사용할 수 있습니다. `npx bla-agents setup`을 실행하세요.

</details>

<details>
<summary><strong>BLA가 앱의 속도를 늦추거나 런타임 출력을 변경하나요?</strong></summary>

비즈니스 핫 루프에는 영향이 없습니다. 예산 파괴자는 $O(1)$ 수론적 불투명 술어($7x^2 - 1 \neq y^2 \pmod 7$)와 비활성 메타데이터 뒤에 위치하며, 16개 벤치마크 대상 모두 100% 입출력 동등성을 유지합니다. 수명이 짧은 CLI 프로세스는 일회성 프리앰블 시작/파싱 비용을 지불합니다(21개 모듈 JS 픽스처에서 측정된 프로세스 시작 비율은 1.16×–1.32×).

</details>

<details>
<summary><strong>Hopper, Ghidra, IDA, WABT를 설치해야 하나요?</strong></summary>

아니요. 26개의 모든 형식 실드가 `bla-agents`에 직접 내장되어 있으며 외부 의존성이 전혀 없습니다.

</details>

<details>
<summary><strong>BLA가 소스 코드나 바이너리를 어디로든 업로드하나요?</strong></summary>

절대로 그렇지 않습니다. 모든 작업은 사용자의 머신에서 100% 로컬로 실행됩니다.

</details>

<a id="documentation"></a>

## 문서

- [설치 및 에이전트 설정](../installation.md)
- [CLI 및 31개 MCP 도구 카탈로그](../cli-and-mcp.md)
- [Counter-REA 기술 방어 매트릭스](../../.agents/skills/blind-llm-agents/references/counter-rea-matrix.md)
- [REA 실증 및 레드블루 보고서](../redteam/empirical-rea-validation.md)
- [면책 조항](../../DISCLAIMER.md) · [MIT 라이선스](../../LICENSE)

## Star 기록

[Star History](https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left)가 [`qybaihe/bla`](https://github.com/qybaihe/bla)의 GitHub Star 증가를 그립니다. 이미지는 약 하루 캐시되며 초 단위 수치가 아닙니다. 이미지를 누르면 전체 기록이 열립니다.

<a href="https://www.star-history.com/?repos=qybaihe%2Fbla&type=date&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&theme=dark&legend=top-left" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
   <img alt="qybaihe/bla 저장소의 Star 기록 차트" src="https://api.star-history.com/chart?repos=qybaihe/bla&type=date&legend=top-left" />
 </picture>
</a>
