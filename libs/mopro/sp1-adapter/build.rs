// Build script: compile the SP1 guest program (./program) to a RISC-V ELF
// using the succinct rust toolchain, and emit it into OUT_DIR so `main.rs`
// can pick it up with `sp1_sdk::include_elf!`.
//
// `sp1_build::build_program` is a thin wrapper around `cargo prove build`
// — same effect as running it manually inside `./program`, but it tracks
// the source files via rerun-if-changed so we don't re-link the host on
// every host source edit.
fn main() {
    sp1_build::build_program("./program");
}
