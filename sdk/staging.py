"""Exclusive offline release staging without following destination symlinks.

The caller controls the staging root. Directory descriptors bind new writes
to the opened directory; an existing release is never replaced.
"""
import os
import secrets
import stat
from pathlib import Path

_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_FILE = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


def _open_or_create(parent, name):
    try:
        return os.open(name, _DIRECTORY, dir_fd=parent)
    except FileNotFoundError:
        try:
            os.mkdir(name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
        return os.open(name, _DIRECTORY, dir_fd=parent)


def _open_path(path, *, create=True):
    # Unlike resolve(), absolute() does not follow a caller's symlinks.
    path = Path(path).absolute()
    current = os.open(path.anchor, _DIRECTORY)
    try:
        for name in path.parts[1:]:
            child = (_open_or_create(current, name) if create else
                     os.open(name, _DIRECTORY, dir_fd=current))
            os.close(current)
            current = child
        return current
    except BaseException:
        os.close(current)
        raise


def read_regular(path, limit):
    """Capture one bounded regular file, never follow a substituted path."""
    path = Path(path).absolute()
    parent = _open_path(path.parent, create=False)
    try:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_size > limit:
                raise ValueError("expected a bounded regular file")
            data = stream.read(limit + 1)
            if len(data) > limit:
                raise ValueError("file exceeds size limit")
            return data
    finally:
        os.close(parent)


def _component(name):
    if not name or name in (".", "..") or "/" in name or "\0" in name:
        raise ValueError("invalid staging path component")


def _cleanup(parent, version, directory, created):
    if directory is None:
        # We could not open/identify the new entry; don't remove an unknown one.
        return
    for name in reversed(created):
        try:
            os.unlink(name, dir_fd=directory)
        except OSError:
            pass
    try:
        # Do not remove a different directory that replaced our entry.
        current = os.stat(version, dir_fd=parent, follow_symlinks=False)
        opened = os.fstat(directory)
        if (current.st_dev, current.st_ino) == (opened.st_dev, opened.st_ino):
            os.rmdir(version, dir_fd=parent)
    except OSError:
        pass

def write_release(output, release_id, version, files):
    """Write an exclusive version directory, with exact modes, using dirfds.

    files maps simple filenames to (bytes, mode). Staging is not a live catalog.
    """
    for name in (release_id, version, *files):
        _component(name)
    root = _open_path(output)
    try:
        parent = _open_or_create(root, release_id)
        try:
            # Exclusive creation rejects existing directories, files or links.
            os.mkdir(version, mode=0o700, dir_fd=parent)
            directory = None
            created = []
            try:
                directory = os.open(version, _DIRECTORY, dir_fd=parent)
                os.fchmod(directory, 0o700)
                for name, (data, mode) in files.items():
                    fd = os.open(name, _FILE, mode, dir_fd=directory)
                    created.append(name)
                    with os.fdopen(fd, "wb") as stream:
                        os.fchmod(stream.fileno(), mode)
                        stream.write(data)
            except BaseException:
                _cleanup(parent, version, directory, created)
                raise
            finally:
                if directory is not None:
                    os.close(directory)
        finally:
            os.close(parent)
    finally:
        os.close(root)
    return Path(output) / release_id / version


def _same_entry(parent, name, expected):
    try:
        current = os.stat(name, dir_fd=parent, follow_symlinks=False)
        return (current.st_dev, current.st_ino) == (expected.st_dev, expected.st_ino)
    except OSError:
        return False


def write_project_files(output, files, *, existing=False, metadata_only=False):
    """Create one new author project under an existing real parent.

    Every destination is relative to opened directory descriptors. Files map
    relative names to bytes; preserve caller umask for normal source files.
    The author CLI may explicitly initialize an existing empty/Git-only
    directory, or add only the two metadata files to existing source code.
    """
    output = Path(output)
    _component(output.name)
    entries = []
    for name, data in files.items():
        path = Path(name)
        if path.is_absolute() or not path.parts:
            raise ValueError("invalid project file path")
        for component in path.parts:
            _component(component)
        entries.append((path.parts, data))
    if metadata_only and set(files) != {"manifest.toml", "registry-card.toml"}:
        raise ValueError("existing source initialization may create only the two metadata files")
    parent = _open_path(output.parent, create=False)
    directories = {}
    created_dirs = []
    created_files = []
    try:
        if not existing:
            os.mkdir(output.name, mode=0o700, dir_fd=parent)
        root = os.open(output.name, _DIRECTORY, dir_fd=parent)
        directories[()] = root
        if not existing:
            created_dirs.append((parent, output.name, root))
        elif not metadata_only:
            present = set(os.listdir(root))
            if present - {".git"}:
                raise ValueError("project directory is not empty; use --manifest-only for existing source")
            if ".git" in present:
                import stat
                if not stat.S_ISDIR(os.stat(".git", dir_fd=root, follow_symlinks=False).st_mode):
                    raise ValueError("expected a real .git directory for starter initialization")
        if existing and metadata_only:
            for name in files:
                try:
                    os.stat(name, dir_fd=root, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise FileExistsError("author metadata already exists")
        for parts, data in entries:
            for depth in range(1, len(parts)):
                key = parts[:depth]
                if key in directories:
                    continue
                current = directories[key[:-1]]
                os.mkdir(key[-1], dir_fd=current)
                child = os.open(key[-1], _DIRECTORY, dir_fd=current)
                directories[key] = child
                created_dirs.append((current, key[-1], child))
            current = directories[parts[:-1]]
            fd = os.open(parts[-1], _FILE, 0o666, dir_fd=current)
            with os.fdopen(fd, "wb") as stream:
                created_files.append((current, parts[-1], os.fstat(stream.fileno())))
                stream.write(data)
    except BaseException:
        for directory, name, identity in reversed(created_files):
            if _same_entry(directory, name, identity):
                try:
                    os.unlink(name, dir_fd=directory)
                except OSError:
                    pass
        for directory, name, opened in reversed(created_dirs):
            if _same_entry(directory, name, os.fstat(opened)):
                try:
                    os.rmdir(name, dir_fd=directory)
                except OSError:
                    pass
        raise
    finally:
        for opened in reversed(list(directories.values())):
            os.close(opened)
        os.close(parent)

def write_package(output, data):
    """Atomically publish one private complete file; never replace a name.

    A private temporary directory is pinned by fd and exists on the same
    filesystem as the final name. Linking is exclusive and atomic; readers
    cannot see a partially written destination.
    """
    output = Path(output)
    _component(output.name)
    if output.suffix != ".stratummod":
        raise ValueError("package must end with .stratummod")
    parent = _open_path(output.parent, create=False)
    temporary = ".stratummod-" + secrets.token_hex(16)
    stage = None
    created = False
    try:
        os.mkdir(temporary, mode=0o700, dir_fd=parent)
        stage = os.open(temporary, _DIRECTORY, dir_fd=parent)
        os.fchmod(stage, 0o700)
        fd = os.open("package", _FILE, 0o600, dir_fd=stage)
        created = True
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # link() cannot replace an existing file, symlink, or directory.
        os.link("package", output.name, src_dir_fd=stage, dst_dir_fd=parent,
                follow_symlinks=False)
        os.fsync(parent)
    finally:
        try:
            if stage is not None:
                try:
                    if created:
                        os.unlink("package", dir_fd=stage)
                    if _same_entry(parent, temporary, os.fstat(stage)):
                        os.rmdir(temporary, dir_fd=parent)
                finally:
                    os.close(stage)
        finally:
            os.close(parent)
    return output
