"""asterfuzz oracle side: image fixtures, syscall programs, three-layer judging.

This package is imported both as a library by the Rust engine's bridge and
directly as an entry point (`python -m oracle.main`). It is a package rather
than a flat script directory because every module here reaches its siblings
through relative imports -- `fixtures` needs the same field-level diff that
`analyze_img` reports, and having the gate and the report disagree would be
worse than having no gate at all.
"""
