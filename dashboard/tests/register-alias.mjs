import fs from "node:fs";
import Module, { registerHooks } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const TESTS_DIR = path.dirname(fileURLToPath(import.meta.url));
const SRC_DIR = path.resolve(TESTS_DIR, "../src");

function resolveTsTarget(request, parentFilename) {
  let basePath = null;
  if (request.startsWith("@/")) {
    basePath = path.join(SRC_DIR, request.slice(2));
  } else if ((request.startsWith("./") || request.startsWith("../")) && parentFilename) {
    basePath = path.resolve(path.dirname(parentFilename), request);
  }
  if (!basePath) return null;

  for (const candidate of [
    basePath,
    `${basePath}.ts`,
    `${basePath}.tsx`,
    path.join(basePath, "index.ts"),
    path.join(basePath, "index.tsx"),
  ]) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

function compileCjs(filePath) {
  const source = fs.readFileSync(filePath, "utf8");
  return ts.transpileModule(source, {
    fileName: filePath,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      jsx: ts.JsxEmit.ReactJSX,
      moduleResolution: ts.ModuleResolutionKind.NodeJs,
      esModuleInterop: true,
    },
  }).outputText;
}

const origResolveFilename = Module._resolveFilename;
Module._resolveFilename = function (request, parent, isMain, options) {
  const resolved = resolveTsTarget(request, parent?.filename);
  if (resolved) return resolved;
  return origResolveFilename.call(this, request, parent, isMain, options);
};

Module._extensions[".ts"] = function (mod, filename) {
  mod._compile(compileCjs(filename), filename);
};
Module._extensions[".tsx"] = Module._extensions[".ts"];

registerHooks({
  load(url, context, nextLoad) {
    if (url.startsWith("file:") && (url.endsWith(".ts") || url.endsWith(".tsx"))) {
      return {
        format: "commonjs",
        shortCircuit: true,
        source: compileCjs(fileURLToPath(url)),
      };
    }
    return nextLoad(url, context);
  },
});
