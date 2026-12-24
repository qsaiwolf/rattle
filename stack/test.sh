#!/bin/bash
# Copyright 2026 Open Rattle contributors
# SPDX-License-Identifier: Apache-2.0
#
# test.sh [CRATE...]: builds each crate of stack/ with rustc alone, in the
# order of CRATES below, and runs its tests. With no names, every crate.
# A crate with src/main.rs is also built as a program, $STACK_OUT/NAME.
# No Cargo and no crates.io: the code is Rattle's Rust dialect, and each
# crate may use only the crates listed before it.
#
# With names, only they and the crates they use are built (the full run
# checks the others).
#
# A failure does not end the run: it goes on with every crate that does not
# use a library that failed to build, lists what failed at the end, and exits 1.
#
# controls.py tests one planted change at a time, and uses three variables to
# rebuild only what the change can reach:
#   STACK_BUILD_ONLY=1   build every library and run no tests (the clean build)
#   STACK_REUSE=DIR      take a library from DIR, a clean build, unless its
#                        folder is STACK_DIRTY or it depends on a rebuilt one
#   STACK_DIRTY=FOLDER   the folder that holds the change
# A crate named on the command line must be rebuilt: when the change can't
# reach it, the run fails instead of testing the clean code. reach.sh makes
# that choice, for this script and for rattle.sh.
#
# STACK_PROGRAMS names further programs to build on these libraries, as
# $STACK_OUT/asked/NAME (reach.sh says how); a relative SOURCE is one in stack/.
#
# Crypto is built with -C opt-level=1: its tests (and those of every crate
# that calls it) spend most of their time in the cipher and hash loops, and
# an unoptimized build runs them several times slower. Debug assertions and
# overflow checks stay on, so a wrong shift or a wrapped add still panics.
# That is for a test run only: with STACK_RUSTFLAGS set (the release image of
# stack/cloud/Containerfile does), crypto is built with those flags alone, as
# every other crate is. test.ps1 builds crypto unoptimized; the speed-up is
# for this script.
set -euo pipefail
cd "$(dirname "$0")"

# folder:crate_name:dependencies (comma separated crate names), in build order
CRATES=(
  "no-panic:no_panic:"
  "foreign:foreign:"
  "ui:ui:"
  "ui-state:ui_state:ui"
  "datetime:datetime:"
  "ui-primitives:ui_primitives:ui,datetime"
  "ui-charts:ui_charts:ui"
  "ui-terminal:ui_terminal:ui,ui_state"
  "http:http:"
  "http2:http2:"
  "compress:compress:"
  "ws:ws:http,compress"
  "json:json:"
  "csv:csv:"
  "toml:toml:"
  "ui-web:ui_web:ui,ui_state,json"
  "ui-desktop:ui_desktop:foreign,ui,ui_state,json,ui_web,compress"
  "crypto:crypto:foreign"
  "uuid:uuid:crypto"
  "tls:tls:crypto"
  "x509:x509:crypto,tls"
  "http3:http3:crypto,http2,tls"
  "ui-pwa:ui_pwa:json,crypto"
  "image:image:compress"
  "assets:assets:json,crypto,image"
  "jobs:jobs:datetime"
  "runtime:runtime:"
  "server:server:http,http2,runtime"
  "https:https:http,http3,crypto,tls,server,ws"
  "metrics:metrics:http,server,no_panic"
  "client:client:http,ws,server,tls,x509,crypto"
  "middleware:middleware:http,server,compress,no_panic"
  "object-store:object_store:http,crypto,tls,x509,server,https,client"
  "log:log:http,json,server,datetime"
  "telemetry:telemetry:json,client,log,metrics,datetime,http,server,no_panic"
  "files:files:http,server,datetime,no_panic"
  "app:app:http,json,crypto,assets,server,datetime,files,compress,image"
  "docs:docs:"
  "bindgen:bindgen:"
  "lsp:lsp:json"
  "session:session:http,crypto,server,no_panic"
  "google-storage:google_storage:json,client,crypto,tls,session,no_panic"
  "secret-store:secret_store:json,datetime,crypto,tls,client,object_store,google_storage"
  "postgres:postgres:crypto,tls,x509"
  "redis:redis:crypto,tls,x509"
  "mail:mail:crypto,tls,x509"
  "db:db:"
  "migrate:migrate:crypto,postgres,db"
  "auth:auth:http,json,crypto,session,no_panic"
  "openid:openid:json,http,crypto,x509,server,https,client,session,auth,tls"
  "notes:notes:ui,http,json,server,crypto,session,db,auth,middleware,https,no_panic"
  "cloud-save:cloud_save:http,json,crypto,server,client,session"
  "rpc:rpc:http,json,ws,server,client,session,crypto"
  "ai-models:ai_models:json,client,rpc"
  "ui-server:ui_server:ui,ui_state,http,server,client,no_panic"
  "ui-live:ui_live:ui,ui_state,ui_web,json,http,ws,server,client,crypto"
  "deploy:deploy:"
  "publish-site:publish_site:crypto,tls,x509,client,object_store,files,assets,datetime"
  "aws:aws:json,crypto,client,object_store,datetime"
  "cloud-db:cloud_db:json,crypto,client,object_store,datetime,aws"
  "cloud-jobs:cloud_jobs:http,json,crypto,session,client,object_store,datetime,no_panic,auth,aws"
  "cbindgen:cbindgen:"
  "serverless:serverless:http,json,server,client"
  "gpu-core:gpu_core:"
  "gpu:gpu:gpu_core"
)

# A typo must not report success without running any tests. Check the
# original argument boundaries before creating the build directory.
for crate in "$@"; do
  for spec in "${CRATES[@]}"; do
    if [[ ${spec%%:*} == "$crate" ]]; then
      continue 2
    fi
  done
  printf 'test.sh: unknown crate %q\n' "$crate" >&2
  exit 2
done

failures=()
fail() {
  failures+=("$1")
}

# The grammar that the proof of stack/http uses must be the one of rattle/examples/http (http/specs.py).
if [ -f http/specs.py ] && [ -d ../rattle/examples/http ] && command -v python3 > /dev/null; then
  python3 -B http/specs.py || fail "http: http/specs.py failed"
fi

# The example release workflow of app does what app/README.md says (app/release_test.py).
# Only in a whole run: the controls, which name crates, never change it.
if [ $# -eq 0 ] && [ -z "${STACK_BUILD_ONLY:-}" ] && [ -f app/release_test.py ] && command -v python3 > /dev/null; then
  python3 -B app/release_test.py || fail "app: app/release_test.py failed"
  # And those that deploy do what cloud/README.md says.
  python3 -B cloud/deploy_test.py || fail "cloud: cloud/deploy_test.py failed"
fi

out=${STACK_OUT:-$(mktemp -d)}
mkdir -p "$out"
want=" $* "
source ./reach.sh
asked_programs test.sh
needed=$(needed_crates)
libraries=()
# The crates, by name, that have no library, so nothing that uses them can be built.
missing=" "
for spec in "${CRATES[@]}"; do
  IFS=: read -r folder name deps <<< "$spec"
  if [ $# -gt 0 ] && [[ $needed != *" $name "* ]]; then
    continue
  fi
  for dep in ${deps//,/ }; do
    if [[ $missing == *" $dep "* ]]; then
      fail "$folder: not built: needs $dep"
      missing+="$name "
      continue 2
    fi
  done
  externs=()
  for dep in ${deps//,/ }; do
    externs+=(--extern "$dep=$out/lib$dep.rlib")
  done
  stale=
  if must_rebuild test.sh "$folder" "$name" "$deps"; then
    stale=1
  fi
  # STACK_RUSTFLAGS adds flags, e.g. "-C opt-level=3" for a release build.
  flags=(--edition 2024 -D warnings -L "$out" ${externs[@]+"${externs[@]}"} ${STACK_RUSTFLAGS:-})
  # Crypto's own flags only when the caller gave none: rustc takes the last of
  # two equal -C options, so adding them after the caller's would turn a
  # release build into opt-level 1 with debug assertions.
  if [ "$name" = crypto ] && [ -z "${STACK_RUSTFLAGS:-}" ]; then
    flags+=(-C opt-level=1 -C debug-assertions=on)
  fi
  if [ -z "$stale" ]; then
    ln -sf "$STACK_REUSE/lib$name.rlib" "$out/lib$name.rlib"
  elif ! rustc "${flags[@]}" --crate-type rlib --crate-name "$name" "$folder/src/lib.rs" -o "$out/lib$name.rlib"; then
    fail "$folder: the library does not build"
    missing+="$name "
    continue
  fi
  libraries+=(--extern "$name=$out/lib$name.rlib")
  if [ -n "${STACK_BUILD_ONLY:-}" ]; then
    :
  elif [ $# -eq 0 ] || [[ $want == *" $folder "* ]]; then
    if rustc "${flags[@]}" --test --crate-name "$name" "$folder/src/lib.rs" -o "$out/$name-tests"; then
      echo "== $folder"
      "$out/$name-tests" -q || fail "$folder: the tests fail"
    else
      fail "$folder: the tests do not build"
    fi
  fi
  # The grammar's proofs have to be about the request heads that the tests use (http/README.md).
  # controls.py tests a copy of this folder alone, which has no grammar beside it.
  if [ "$folder" = http ] && [ -d ../rattle/examples/http ]; then
    python3 -B http/heads.py || fail "http: http/heads.py failed"
  fi
  # A crate with a src/main.rs is also a program: build it, linked to its library.
  if [ -n "$stale" ] && [ -f "$folder/src/main.rs" ]; then
    rustc "${flags[@]}" --extern "$name=$out/lib$name.rlib" --crate-type bin --crate-name "$name" "$folder/src/main.rs" -o "$out/$name" ||
      fail "$folder: the program does not build"
  fi
done

# The programs that STACK_PROGRAMS asks for, each on every library of this run.
for i in "${!asked_names[@]}"; do
  options=()
  IFS=$'\t' read -r -a options <<< "${asked_options[i]}"
  mkdir -p "$out/asked"
  rustc --edition 2024 -D warnings -L "$out" "${libraries[@]}" ${STACK_RUSTFLAGS:-} ${options[@]+"${options[@]}"} --crate-name "${asked_names[i]}" "${asked_sources[i]}" -o "$out/asked/${asked_names[i]}" ||
    fail "${asked_names[i]}: the program does not build"
done

if [ ${#failures[@]} -gt 0 ]; then
  echo "test.sh: failures" >&2
  printf '  %s\n' "${failures[@]}" >&2
  exit 1
fi
