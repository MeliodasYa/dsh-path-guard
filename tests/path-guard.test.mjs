import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("Catches traversal sinks, Zip Slip, prefix bypass and naive ../ stripping", () => {
  const js = `
import AdmZip from "adm-zip";
app.get("/files/:name", (req, res) => {
  res.sendFile(path.join(UPLOAD_DIR, req.params.name));
});
function inside(full, rootDir) {
  return full.startsWith(rootDir);
}
const clean = input.replace(/\\.\\.\\//g, "");
for (const entry of zip.getEntries()) {
  fs.writeFileSync(path.join(dest, entry.entryName), entry.getData());
}
`;
  const jsRules = new Set(scanText(js, "src/files.ts").map((f) => f.ruleId));
  for (const r of ["PATH_TRAVERSAL_SINK", "PREFIX_CHECK_WITHOUT_SEPARATOR", "NAIVE_DOTDOT_STRIP", "ZIP_SLIP_EXTRACTION"]) assert.ok(jsRules.has(r), r);

  const py = `
import tarfile

def download():
    return send_file(os.path.join(BASE, request.args["f"]))

def unpack(p, dest):
    with tarfile.open(p) as tf:
        tf.extractall(dest)

def ok(full, base_dir):
    return full.startswith(base_dir)

name = name.replace("../", "")
`;
  const pyRules = new Set(scanText(py, "app/files.py").map((f) => f.ruleId));
  for (const r of ["PATH_TRAVERSAL_SINK", "ZIP_SLIP_EXTRACTION", "PREFIX_CHECK_WITHOUT_SEPARATOR", "NAIVE_DOTDOT_STRIP"]) assert.ok(pyRules.has(r), r);

  const safe = `res.sendFile(safeJoin(req.params.name));\nreturn send_from_directory(BASE, request.args["f"])`;
  assert.equal(scanText(safe, "src/ok.ts").length, 0);
});

test("safeJoin generator rejects escapes at runtime and passes self-audit", async () => {
  const res = generate({ input: "uploads" });
  assert.equal(res.ok, true);
  assert.equal(scanText(res.js, "safe-join.mjs").length, 0);
  assert.equal(scanText(res.py, "safe_join.py").length, 0);

  const mod = await import("data:text/javascript," + encodeURIComponent(res.js));
  const root = path.resolve("sandbox-root");
  assert.equal(mod.safeJoin("a/b.txt", root), path.join(root, "a", "b.txt"));
  assert.equal(mod.safeJoin("/etc/passwd", root), path.join(root, "etc", "passwd"));
  for (const bad of ["../secret", "a/../../x", "..", "", "x\0y"]) assert.throws(() => mod.safeJoin(bad, root), bad);
  assert.equal(generate({ input: "../etc" }).ok, false);
});

test("Cordis plugin registration enforces ownerAdmission 403/200", async () => {
  const routes = []; const tools = [];
  applyPlugin({
    inject(deps, fn) {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.push(t) } });
      if (deps.includes("webServer")) fn({ connection: { admit: () => ({ peer: { principal: { kind: "owner" } } }) }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  assert.equal(tools.length, 2);
  let status = 0;
  const res = { headersSent: false, writeHead(s) { status = s; }, end() {} };
  await routes[0].handler({ url: "/dsh-path-guard/api/state", method: "GET" }, res, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ url: "/dsh-path-guard/api/state", method: "GET" }, res, { principal: { kind: "owner" } });
  assert.equal(status, 200);
});
