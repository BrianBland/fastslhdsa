//! Callbacks the compiler's coverage instrumentation (-ffuzz: inline 8-bit
//! counters and a PC table) expects. Compiled as its own object so its
//! exports do not clash with the instrumented compilation unit. The counters
//! themselves are read through the linker's section bounds (coverage.zig).

export threadlocal var __sancov_lowest_stack: usize = 0;

export fn __sanitizer_cov_8bit_counters_init(start: usize, end: usize) void {
    _ = start;
    _ = end;
}

export fn __sanitizer_cov_pcs_init(start: usize, end: usize) void {
    _ = start;
    _ = end;
}

export fn __sanitizer_cov_trace_pc_indir(callee: usize) void {
    _ = callee;
}
