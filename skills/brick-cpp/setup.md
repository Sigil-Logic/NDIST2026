# Toolchain, cpp2v and the build

Installed and exercised on an Apple-silicon Mac (macOS 26) on 2026-12-08. Steps marked *ran* were run
there; anything else is from upstream docs. Linux is upstream's main platform and should need none of
the macOS deviations below (*not tried*). Paths assume the workspace is at `~/dev/workspace`.

## Contents

1. What an install contains
2. Using it
3. Reinstalling or updating
4. cpp2v
5. A theory of your own
6. Editing loop for agents

## 1. What an install contains

| Thing | Where | Version |
|---|---|---|
| Workspace meta-repo | `~/dev/workspace` | `a6a3bde` (2026-12-07) |
| BRiCk | `~/dev/workspace/fmdeps/BRiCk` | `25a220935` (2026-12-08) |
| Rocq (SkyLabs fork) | `~/dev/workspace/vendored/rocq` | 9.4+alpha, OCaml 5.5.2 |
| opam switch | `~/dev/_opam` | about 190 pinned packages, forked dune 3.26 |
| Built tools | `~/dev/workspace/_build/install/default/bin` | `rocq`, `cpp2v`, `rocq-ed`, `vsrocqtop` |
| Clang for cpp2v | `/opt/homebrew/opt/llvm@22` | 22.1.8 |

The proprietary automation (`fmdeps/auto`) is **not** installed. `fmdeps/auto-docs` is cloned for
reading but does not build without it. Disk use: about 2.3 GB each for `_build` and `_opam`.

BRiCk is a monorepo (`rocq-skylabs-brick`, `-cpp2v`, `-brick-cpp-prog`, `-prelude`, `-iris`, …) built
inside the workspace together with forks of Rocq, dune, Iris, stdpp and elpi. There are no releases;
record the commits above with any result.

## 2. Using it

Every command needs the workspace environment. Put this in a file such as `~/dev/env.sh` and source
it (*ran*; the first line is the macOS part):

```sh
export PATH=/opt/homebrew/opt/llvm@22/bin:/opt/homebrew/opt/make/libexec/gnubin:/opt/homebrew/opt/gnu-sed/libexec/gnubin:/opt/homebrew/bin:$PATH
eval $(opam env --switch=$HOME/dev --set-switch)
cd $HOME/dev/workspace
export PATH=$PWD/_build/install/default/bin:$PWD/dev/bin:$PATH
export OCAMLPATH=$PWD/_build/install/default/lib:$OCAMLPATH
export WORKSPACE=$PWD
```

```sh
source ~/dev/env.sh && dune build --display=short @fmdeps/brick-cpp-examples/all
```

Rules (upstream `AGENTS.md`, and they matter): run dune from the workspace root; never two `dune`
processes at once; never `dune --root`. A theory must live under the workspace root to see the
workspace's Rocq, so project theories go in `~/dev/workspace/fmdeps/<name>/` (untracked there).
Copying the directory in works (*ran*; `examples/check.sh` does it); a symlink is *not yet tried*.

Build output is noisy: every file importing `skylabs.lang.cpp.cpp` prints about ten
`notation-overridden` warnings and `rewrite` prints a rename-to-`rw` deprecation. Filter them:

```sh
dune build --display=short @fmdeps/brick-cpp-examples/all 2>&1 | grep -v "^ *rocq\|notation-overridden\|Warning\|bi_scope\|rewrite-rw\|ssreflect"
```

## 3. Reinstalling or updating

What worked (*ran*), with the deviations from upstream's README that macOS needed:

```sh
brew install opam gnu-sed uv direnv llvm@22 bash make zlib gmp libffi pkgconf cmake
mkdir -p ~/dev && cd ~/dev && git clone https://github.com/SkyLabsAI/workspace.git && cd workspace
make clone-public -j GITHUB_URL=https://github.com/
git clone https://github.com/SkyLabsAI/rocq-agent-toolkit.git fmdeps/rocq-agent-toolkit
opam init --bare --no-setup -y
make dev-setup-opam                       # switch at ~/dev/_opam, plus the archive and skylabs-ai repos
eval $(opam env --switch=$HOME/dev --set-switch)
opam install -y dev/opam-deps/skylabs-deps.opam
make ide-prepare                          # Rocq, rocq-ed, vsrocq, cpp2v
dune build --display=short @fmdeps/BRiCk/install
```

- macOS ships make 3.81 and bash 3.2; the workspace needs make ≥ 4 and bash ≥ 5.2, hence the `PATH` in
  `env.sh` (`make` must resolve to GNU make 4).
- Homebrew's default `llvm` is 23, which the version check rejects (it wants ≥ 20 and < 23). Use `llvm@22`.
- `make dev-check-ver` fails on `uv` (wants 0.9.x; Homebrew has 0.13). The build does not use `uv`, so
  skip the full check and run `make dev-setup-opam` directly.
- `rocq-agent-toolkit` is marked private in `dev/repos/config.mk`, so `clone-public` skips it, but
  `make ide-prepare` needs it and it is publicly cloneable. Clone it by hand as above.
- opam stops and asks about a missing system `zlib` if it is not installed first.
- Do not run plain `dune build` or `make stage1` at the root: they reach `auto-docs` and the private repos.
  Build `@fmdeps/BRiCk/install` and the project's own alias.
- `direnv` is optional; `env.sh` does what `.envrc` does.

To update: `git pull` in the workspace and in `fmdeps/BRiCk` and `vendored/*`, reinstall the opam deps
file if it changed, rebuild, then read `fmdeps/BRiCk/CHANGES.md` for breaking changes and rebuild the
examples in this skill (`examples/check.sh`) to see what moved.

## 4. cpp2v

```sh
cpp2v -v -o file_cpp.v file.cpp -- <clang flags>
```

`file.cpp` becomes `file_cpp.v`, defining the Rocq value `source` (so `file_cpp.source`). On macOS,
cpp2v cannot find standard headers by itself; pass the resource directory and the SDK (*ran*):

```sh
cpp2v -v -o spike_cpp.v spike.cpp -- -std=c++20 -fno-exceptions -fno-rtti -fno-strict-aliasing \
  -resource-dir $(clang -print-resource-dir) -isysroot $(xcrun --show-sdk-path) \
  -I<NDIST2026>/pq-tftp/icd/c-api/include
```

The flags after `--` must be the real build's flags and target: BRiCk's guarantees are about the AST
Clang produced. (`-std=c++20` is the examples' choice; upstream demos use c++23 with libc++.)

What the output looks like for code against the ICD headers (*ran*, on `examples/spike.cpp`):

- A file including `pqt_common.h` gives about 2,300 lines, mostly Darwin typedefs from `<stdint.h>` and
  `<stddef.h>`; `--no-system` did not remove them. Harmless, and it compiles in a few seconds.
- An `extern "C"` function is `Nglobal (Nid "spike_sum")`, calling convention `CC_C`, and
  `exception_spec.MayThrow` even under `-fno-exceptions`.
- `pqt_bytes` is `Nglobal (Nid "pqt_bytes")`; a struct in an unnamed namespace is
  `Nscoped (Nglobal Nanonymous) (Nid "State")`. Both come with generated constructors, assignment
  operators and a destructor.
- `static_cast<State *>(mem)` from `void *` is `Estatic_cast (Cbitcast …)`.
- Copying a struct is a call to its defaulted constructor or `operator=`.

Other options: `--no-elaborate`, `--check-types`, `--name-test <file>`, `-q`. For experiments, embed
source in a `.v` file (*ran*):

```coq
Require Import skylabs.lang.cpp.parser.plugin.cpp2v.
cpp.prog idsrc flags "-std=c++20" prog cpp:{{
  extern "C" unsigned spike_id(unsigned x) { return x; }
}}.
```

## 5. A theory of your own

`examples/dune` and `examples/dune-project` are a working minimal theory (*ran*):

```lisp
; dune-project
(lang dune 3.26)
(using rocq 0.15)

; dune
(rocq.theory
 (name brick_examples)
 (theories rocq-stdlib rocq-iris rocq-stdpp rocq-skylabs-prelude rocq-skylabs-iris
  rocq-skylabs-brick rocq-skylabs-brick-cpp-prog))
```

The directory needs its own `dune-project` with `(using rocq 0.15)`; the workspace root does not enable it.

For the examples, `check.sh` runs cpp2v and puts the AST file beside the others. For real work, generate
it with a dune rule so it cannot drift from the source (*not yet run*):

```lisp
(rule
 (targets codec_cpp.v.stderr codec_cpp.v)
 (deps (:input codec.cpp) (glob_files_rec include/**.h))
 (action
  (with-stderr-to codec_cpp.v.stderr
   (run cpp2v -v %{input} -o codec_cpp.v -- <the build's flags>))))
```

The `-resource-dir` and `-isysroot` values are machine-specific, so the rule needs them from the
environment or a generated include; settle that when writing the first real rule and record it here.

## 6. Editing loop for agents

`rocq-ed` is built (`rocq-ed init path/to/file.v`, `rocq-ed --help`): a command-line proof session meant
for agents. *Not yet tried.* What was used instead and works: put `Show.` and `Search …` before an
`Abort.` at the point of interest and rebuild; a rebuild of a small file takes about two seconds.
The supported editor for people is vsrocq.
