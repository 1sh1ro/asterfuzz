"""The guest's kernel command line has to say where its output goes.

A kernel with no `console=` writes to the VGA console. QEMU runs with
`-display none`, so that output goes nowhere: the guest boots, works, and
prints nothing to the serial log. Every observation drawn from that log is
an observation of nothing.

This is not hypothetical. An ISO built without `console=ttyS0` in the
kernel command line produced exactly that, and the canary reported every
recorded divergence as "VANISHED -- a fix", because a case that printed
nothing looks exactly like a case whose bug stopped happening.

So the cmdline is built rather than patched, and a grub.cfg that names no
console is an error rather than a silently console-less ISO.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from runner.main import _add_kernel_arg  # noqa: E402

GRUB_MULTIBOOT = """\
# AUTOMATICALLY GENERATED FILE

menuentry 'asterinas' {
    multiboot2 /boot/asterinas-osdk-bin SHELL=/bin/sh PATH=/bin:/benchmark -- sh -l
    module2 --nounzip /boot/initramfs.cpio.gz
    boot
}
"""

GRUB_LINUX = """\
menuentry 'asterinas' {
    linux /boot/asterinas-osdk-bin AFASTYPE=ext2 loglevel=error earlycon console=ttyS0 -- sh -l
    initrd /boot/initramfs.cpio.gz
    boot
}
"""


def test_the_arg_goes_onto_the_kernel_command_line():
    out = _add_kernel_arg(GRUB_MULTIBOOT, "console=ttyS0")
    assert "console=ttyS0" in out
    # The line that carries the kernel is the one that changed.
    kernel_line = [ln for ln in out.splitlines() if "multiboot2 " in ln][0]
    assert "console=ttyS0" in kernel_line


def test_the_arg_goes_onto_a_linux_line_too():
    out = _add_kernel_arg(GRUB_LINUX, "AFASTYPE=ext2")
    kernel_line = [ln for ln in out.splitlines() if ln.lstrip().startswith("linux ")][0]
    assert "AFASTYPE=ext2" in kernel_line


def test_an_existing_console_is_not_duplicated():
    out = _add_kernel_arg(GRUB_LINUX, "console=ttyS0")
    assert out.count("console=ttyS0") == 1


def test_the_other_lines_are_left_alone():
    out = _add_kernel_arg(GRUB_MULTIBOOT, "console=ttyS0")
    assert "module2 --nounzip /boot/initramfs.cpio.gz" in out
    assert "boot" in out
    assert out.count("\n") == GRUB_MULTIBOOT.count("\n")


def test_a_grub_cfg_with_no_kernel_line_is_an_error():
    """A grub.cfg with no `linux`/`multiboot2` line cannot be patched.

    Failing loudly is the point: the old code's `str.replace` did nothing
    at all in that case and the ISO was built without the argument.
    """
    try:
        _add_kernel_arg("menuentry 'x' {\n    boot\n}\n", "console=ttyS0")
    except RuntimeError:
        return
    raise AssertionError("a grub.cfg with no kernel line must not be "
                         "patched silently")
