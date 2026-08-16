// Example: batch vs interactive exec modes.
// Default / `exec batch` captures output (no TTY).
// `exec interactive` opens an SSH-style PTY session (opt-in).

operation demo() {
    options {
        // Batch (default): safe for agents / non-TTY environments
        exec batch echo {"hello from batch"};

        // Interactive: only when the script opts in (e.g. remote mc)
        // Uncomment on a real TTY connected to a paired server:
        // exec interactive mc;
    }
}
