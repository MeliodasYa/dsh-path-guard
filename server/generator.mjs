/**
 * safeJoin / safe_join generator bound to a root directory name.
 */
export function generate({ input = "" } = {}) {
  const root = String(input || "").trim() || "uploads";
  if (!/^[A-Za-z0-9_\-./]+$/.test(root) || root.includes("..")) {
    return { ok: false, error: "Root must be a plain directory name such as 'uploads' or 'data/files' (letters, digits, - _ . /, no '..')." };
  }
  const envName = root.replace(/[^A-Za-z0-9]+/g, "_").replace(/^_+|_+$/g, "").toUpperCase() + "_DIR";

  const js = `import path from "node:path";

// Every user-supplied path must go through safeJoin before touching the filesystem.
const ROOT = path.resolve(process.env.${envName} || ${JSON.stringify(root)});

export function safeJoin(userPath, root = ROOT) {
  const raw = String(userPath ?? "");
  if (raw.includes("\\0")) throw new Error("Invalid path: NUL byte");
  const full = path.resolve(root, "." + path.sep + raw);
  const rel = path.relative(root, full);
  if (rel === "" || rel === ".." || rel.startsWith(".." + path.sep) || path.isAbsolute(rel)) {
    throw new Error("Path escapes the allowed directory");
  }
  return full;
}

// Zip Slip guard for archive entries (adm-zip, unzipper, yauzl, tar-stream ...).
export function safeEntryTarget(entryName, dest = ROOT) {
  return safeJoin(String(entryName).replace(/\\\\/g, "/"), dest);
}
`;

  const py = `import os
import tarfile
from pathlib import Path

# Every user-supplied path must go through safe_join before touching the filesystem.
ROOT = Path(os.environ.get(${JSON.stringify(envName)}, ${JSON.stringify(root)})).resolve()


def safe_join(user_path: str, root: Path = ROOT) -> Path:
    if "\\x00" in user_path:
        raise ValueError("Invalid path: NUL byte")
    full = (root / user_path.lstrip("/\\\\")).resolve()
    if full == root or not full.is_relative_to(root):
        raise ValueError("Path escapes the allowed directory")
    return full


def safe_extract_tar(archive: str, dest: Path = ROOT) -> None:
    with tarfile.open(archive) as tf:
        tf.extractall(dest, filter="data")
`;
  return { ok: true, root, envName, js, py, code: `// ===== Node.js =====\n${js}\n# ===== Python 3.9+ =====\n${py}` };
}
