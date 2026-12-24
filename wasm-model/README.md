# `wasm-model/` — Core WebAssembly (`wasm32`) Formal Model (RFC #76, Issue #20)

Initial pure-AnTT formalization of the single-threaded core `wasm32` subset following [`rfcs/0076-wasm-target.md`](../rfcs/0076-wasm-target.md) and matching the layout of [`win-model/win-user/antt/`](../win-model/win-user/antt/).

## Contents (`wasm/antt/WasmCore/`)
- `Types.antt`: value types (`i32`, `i64`), typed runtime values, operand stack typing (`StackTyped`), instruction AST (including structured `ifElse` and `select`), and decidable equality helpers.
- `Validate.antt`: W3C WebAssembly stack-type validation rules (`checkInstr`, `checkSeq`).
- `Step.antt`: small-step operational semantics (`stepInstr`, `runSeq`).
- `Sound.antt`: inductive type-safety (progress + preservation) proofs for the core subset (**0 holes, 0 axioms**).
- `Memory.antt`: linear memory model (`memRead`, `writeCell`, `memGrow`) with machine-checked bounds-safety theorems (`oobReadTraps`, `oobWriteTraps`, `writePreservesSize`, `writeReadSame`, `writeReadOther`, `growIncreasesSize`, `loadI32Safe`, `storeI32Safe`).
- `Control.antt`: structured `block`/`loop`/`br`/`br_if` model with explicit fuel-bounded termination (`brAlwaysExits`, `brIfZeroFallsThrough`, `brIfSucBranches`, `blockCatchesBr0`, `blockPropagatesBrSuc`, `loopOutOfFuelTraps`).
- `Leb128.antt`: unsigned `LEB128` decoder with explicit byte budget and bounds-safety theorems (`decodeEmptyTruncates`, `decodeZeroFuelTooLong`, `decodeSingleFinalOk`, `decodeFinalOverflow`, `decodeOverlongRefused`, `decodeConsumesBound`) plus reduction sanity tests (`0`, overlong, `128`).
- `Wasi.antt`: formal `WASI 0.3` / `wit/http-guard.wit` boundary specification proving zero-copy span bounds safety (`guardHeadOkBounds`), header-size/control-byte/CL+TE rejections (`guardHeadTooLarge`, `guardHeadControlByte`, `guardHeadAmbiguous`), and exact stream framing (`handleStreamOkEq`, `handleStreamMismatch`).
- `Wrap.antt`: fuel-bounded modular wrapping arithmetic (`modAux`, `wrapAdd`, `wrapSub`, `wrapMul`) proving strict result bounds (`modBelow`, `wrapAddBound`, `wrapSubBound`, `wrapMulBound`), small-value identity (`modSmallId`), and wrap-around examples (`(3+2) mod 4 = 1`, `(1-3) mod 4 = 2`).
- `Module.antt`: W3C WebAssembly binary module header (`\0asm` + version `1`) and monotonic section-order validator (`goodHeaderOk`, `shortHeaderRefused`, `badMagicRefused`, `badVersionRefused`, `customAllowedAnywhere`, `unknownSectionRefused`, `dupSectionRefused`, `outOfOrderRefused`).
- `Locals.antt`: verified `local.get`/`local.set`/`local.tee` operations (`oobGetReturnsNone`, `oobSetReturnsNone`, `setPreservesLen`, `getAfterSetSame`, `getAfterSetOther`, `setPreservesTyping`, `teeKeepsValueOnStack`, `getOnEmptyTraps`, `setOnEmptyStackTraps`).
- `BrTable.antt`: verified `br_table` multi-way dispatch (`brTableEmptyUsesDefault`, `brTableHeadHitsFirst`, `brTableStepSuc`, `brTableOobUsesDefault`, `brTableAlwaysValid`, `stepBrTableBranches`, `stepBrTableEmptyStuck`).
- `Call.antt`: verified function call frame isolation and fuel-bounded call depth (`callZeroFuelExhausts`, `callEmptyStackTraps`, `callIsolatesCallerStack`, `callCalleeTrapPropagates`, `callCalleeExhaustPropag`, `splitAppendExact`, `checkTypesSound`, `checkTypesRefl`).
- `I32Ops.antt`: verified `i32` division/remainder traps and shift masking (`divUZeroTraps`, `remUZeroTraps`, `divSZeroTraps`, `divSMinNegOneTraps`, `remUNonZeroBounded`, `shamtZeroIsZero`, `shamt32IsZero`, `shamt33IsOne`, `shamtMaskLt32`).
- `Tests.antt`: machine-checked theorems proving valid programs run to exact results (`add`, `double`, `ifElse`) and invalid programs (underflow, type mismatch, mismatched branches, empty `drop`) are statically rejected.

## WASI 0.3 Interface (`wit/`)
- `wit/http-guard.wit`: `WASI 0.3` (Preview 3) Component Model `WIT` interface (`openrattle:core@0.1.0`) specifying zero-copy `parse-head` and native async `handle-stream(body: stream<u8>, expected-len: u64)`.

## Check Locally
```sh
cd wasm-model/wasm/antt
../../../antt/target/release/antt check --no-cache .
```

## Not Here Yet (Next Steps for #20)
- Full section payload decoder tested against the official `WebAssembly/testsuite` (`assert_invalid`, `assert_malformed`).
- Lean twin (`wasm-model/wasm/lean/`) and `wasm-model/wasm-run/`.
