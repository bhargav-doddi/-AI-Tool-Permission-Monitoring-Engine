"""Read-only access to synthetic fixture files under a fixed sandbox root."""
from pathlib import Path


class SandboxViolation(ValueError):
    pass


class FileSandbox:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def read_text(self, requested_path: str) -> str:
        raw = Path(requested_path)
        if raw.is_absolute():
            raise SandboxViolation("Absolute paths are not permitted")
        candidate = self.root.joinpath(raw)
        # Reject symlinks in any existing path component, including a final file.
        current = self.root
        for part in raw.parts:
            if part in ("..", ""):
                raise SandboxViolation("Path traversal is not permitted")
            current = current / part
            if current.is_symlink():
                raise SandboxViolation("Symlinks are not permitted in the sandbox")
        resolved = candidate.resolve()
        if resolved != self.root and self.root not in resolved.parents:
            raise SandboxViolation("Path escapes the sandbox")
        if not resolved.is_file():
            raise FileNotFoundError("Sandbox fixture not found")
        return resolved.read_text(encoding="utf-8")

