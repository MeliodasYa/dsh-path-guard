/**
 * Path traversal & Zip Slip scanner for JS/TS and Python (zero external dependencies).
 */
import path from "node:path";

const JS_EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js")) return false;
  const ext = path.extname(norm);
  return JS_EXTS.has(ext) || ext === ".py";
}

function codeLines(text, lang) {
  let src = String(text || "");
  if (lang === "js") src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => (lang === "js" ? line.replace(/(^|[^:"'`\\])\/\/.*$/, "$1") : line.replace(/(^|\s)#.*$/, "$1")));
}

const JS_SRC = /\b(?:req|request|ctx\.request|ctx)\.(?:params|query|body|path|url|originalUrl|files?)\b|\bsearchParams\.get\(|\bc\.req\.(?:param|query)\(/;
const PY_SRC = /\brequest\.(?:args|form|files|values|json|GET|POST|data|path_params|query_params|match_info|view_args)\b|\brequest\.get_json\(/;
const JS_SINK = /\bpath\.(?:join|resolve|normalize)\s*\(|\bres\.(?:sendFile|download|attachment)\s*\(|\bfs(?:\.promises)?\.\w+\s*\(|\bcreate(?:Read|Write)Stream\s*\(|\b(?:readFile|writeFile|unlink|rm|readdir|stat)\s*\(|\bimport\s*\(|\brequire\s*\(/;
const PY_SINK = /\bopen\s*\(|\bos\.path\.join\s*\(|\bsend_file\s*\(|\bFileResponse\s*\(|\bPath\s*\(|\bos\.(?:remove|unlink|listdir|rename|makedirs|stat)\s*\(|\bshutil\.\w+\s*\(|\.read_text\s*\(|\.read_bytes\s*\(/;
const SAFE_LINE = /safeJoin|safe_join|is_relative_to|commonpath|path\.basename\s*\(|os\.path\.basename\s*\(|secure_filename|send_from_directory|\broot\s*:/;
const ENTRY_NAME = /\b(?:entry|file|header|member|item|zipEntry|f)\.(?:path|entryName|fileName|filename|name)\b/;

export function scanText(rawText, fileLabel = "src/files.ts") {
  const lang = path.extname(String(fileLabel).toLowerCase()) === ".py" ? "py" : "js";
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, lang);
  const findings = [];
  const push = (ruleId, severity, i, column, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, column + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  const win = (a, b) => lines.slice(Math.max(0, a), Math.min(lines.length, b)).join("\n");
  const fileText = lines.join("\n");
  const usesTar = /\btarfile\b|\.tar\b|\btar\.(?:x|extract)\b/.test(fileText);
  const usesArchive = /adm-zip|unzipper|yauzl|jszip|decompress|tar-stream|node-stream-zip|\btar\b|zipfile|tarfile/i.test(fileText);

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;

    const src = (lang === "js" ? JS_SRC : PY_SRC).exec(code);
    const sink = (lang === "js" ? JS_SINK : PY_SINK).exec(code);
    if (src && sink && !SAFE_LINE.test(code)) {
      push("PATH_TRAVERSAL_SINK", "CRITICAL", i, sink.index,
        "Request-controlled input reaches a filesystem path: '../../' sequences or an absolute path (path.resolve / os.path.join discard the base) escape the intended directory.",
        "Resolve against a fixed root and verify containment (`safeJoin(root, input)` / `Path.resolve().is_relative_to(root)`), or map IDs to server-side filenames.");
    }

    if (lang === "py") {
      const ex = /\.extract(?:all)?\s*\(/.exec(code);
      if (ex && usesTar && !/filter\s*=/.test(code)) {
        push("ZIP_SLIP_EXTRACTION", "CRITICAL", i, ex.index,
          "`tarfile.extractall()/extract()` without `filter=` writes members such as '../../.ssh/authorized_keys' or absolute paths and follows malicious symlinks (CVE-2007-4559).",
          "Pass `filter=\"data\"` (Python 3.12+, backported to 3.8.17+) or validate each member's resolved path before extracting.");
      }
    } else if (usesArchive) {
      const en = ENTRY_NAME.exec(code);
      if (en && /\bpath\.(?:join|resolve)\s*\(|createWriteStream\s*\(|writeFile\w*\s*\(|mkdir\w*\s*\(/.test(code) && !/safeJoin|startsWith|relative\s*\(/.test(win(i - 2, i + 5))) {
        push("ZIP_SLIP_EXTRACTION", "CRITICAL", i, en.index,
          "Archive entry name is joined into the output path unchecked (Zip Slip): an entry named '../../app/server.js' overwrites files outside the target folder.",
          "Resolve `path.resolve(dest, entryName)` and reject it unless `path.relative(dest, full)` stays inside dest (no leading '..', not absolute).");
      }
    }

    const pre = (lang === "js"
      ? /\.startsWith\s*\(\s*([\w.$]*(?:root|Root|ROOT|base|Base|BASE|dir|Dir|DIR|folder|Folder)[\w$]*)\s*\)/
      : /\.startswith\s*\(\s*([\w.]*(?:root|ROOT|base|BASE|dir|DIR|folder)\w*)\s*\)/).exec(code);
    if (pre && !/path\.sep|os\.sep|\+\s*["'`]\/["'`]/.test(code)) {
      push("PREFIX_CHECK_WITHOUT_SEPARATOR", "HIGH", i, pre.index,
        `Containment check \`startsWith(${pre[1]})\` without a trailing separator accepts sibling paths such as '/srv/uploads-evil/x' for root '/srv/uploads'.`,
        lang === "js"
          ? "Use `const rel = path.relative(root, full); if (rel.startsWith(\"..\" + path.sep) || rel === \"..\" || path.isAbsolute(rel)) reject;`."
          : "Use `Path(full).resolve().is_relative_to(Path(root).resolve())` or `os.path.commonpath([root, full]) == root`.");
    }

    const strip = /\.replace(?:All)?\s*\(\s*(?:\/(?:\\\.){2}|["'`]\.\.[\\/]?["'`])/.exec(code);
    if (strip) {
      push("NAIVE_DOTDOT_STRIP", "HIGH", i, strip.index,
        "Removing '../' with a single replace is bypassable: '....//' collapses back into '../' after one pass, and URL-encoded or backslash variants slip through.",
        "Do not sanitize by string replacement; resolve the full path and verify it stays inside the root directory.");
    }
  }
  return findings;
}
