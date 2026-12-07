"""Linux: instalación exclusiva de objetos durables, sin ventana de hardlinks."""
import ctypes
import errno
import os


RENAME_NOREPLACE = 1


def rename_noreplace(directory_fd, source, destination):
    """Rename one entry within a retained directory; never replace a destination.

    No check-then-rename fallback: an unsupported kernel/filesystem fails closed.
    The caller owns locking, data fsync, directory fsync and recovery.
    """
    names = tuple(os.fsencode(value) for value in (source, destination))
    if any(name in (b'', b'.', b'..') or b'/' in name or b'\x00' in name
           for name in names) or names[0] == names[1]:
        raise ValueError('atomic_install_name')
    if type(directory_fd) is not int or directory_fd < 0:
        raise ValueError('atomic_install_descriptor')
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError as error:
        raise OSError(errno.ENOSYS, 'renameat2 unavailable') from error
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    ctypes.set_errno(0)
    if rename(directory_fd, names[0], directory_fd, names[1], RENAME_NOREPLACE) != 0:
        code = ctypes.get_errno() or errno.EIO
        raise OSError(code, os.strerror(code), source, None, destination)
