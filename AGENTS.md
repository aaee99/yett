# Yett

A native SSH client for Windows built with Rust and GPUI. Prioritize low input latency, minimal memory usage, and near-zero CPU usage when idle.

## MVP

- Store data locally in SQLCipher with a master password. Link hosts and credentials by ID. Support password and SSH key authentication.
- Use `ssh2` / `libssh2` for SSH. Support an interactive PTY, tabs, resizing, scrolling, text selection, and copying.
- SFTP, tunnels, cloud sync, and KDBX import are outside the MVP.

## Implementation rules

- Avoid large libraries.
- Do not use Tokio or russh. Handle SSH sessions on one thread with `polling`. Keep network I/O, disk I/O, and database unlocking off the GPUI thread.
- Pass bytes directly to `alacritty_terminal`. Reuse buffers and bound queues and scrollback. Cache rows and skip rendering hidden tabs.
- Verify the host key before authentication. Ask the user to confirm the fingerprint on the first connection. Block sign-in if the host key changes.
- Abort database opening if SQLCipher is unavailable. Never log secrets. When locking the app, close the database and all sessions and clear secret buffers.

## Verification

Use a local SSH server to test input, resizing, Vim, and rejection of a changed host key. Verify that the database reopens and rejects an incorrect password. Benchmark release builds with 1, 10, and 50 sessions. Record memory usage, idle CPU usage, and p99 input latency under load.
