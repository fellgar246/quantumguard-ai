"use strict";

const ts = require("/opt/quantumguard/typescript.js");
const readline = require("node:readline");

const scriptKinds = new Map([
  ["js", ts.ScriptKind.JS], ["mjs", ts.ScriptKind.JS], ["cjs", ts.ScriptKind.JS], ["jsx", ts.ScriptKind.JSX],
  ["ts", ts.ScriptKind.TS], ["mts", ts.ScriptKind.TS], ["cts", ts.ScriptKind.TS], ["tsx", ts.ScriptKind.TSX],
]);
const digestNames = new Map([
  ["md5", "md5"], ["sha1", "sha-1"], ["sha-1", "sha-1"], ["sha256", "sha-256"],
  ["sha-256", "sha-256"], ["sha512", "sha-512"], ["sha-512", "sha-512"],
]);
const webAlgorithms = new Map([
  ["rsa-oaep", ["rsa", "encryption"]], ["rsa-pss", ["rsa", "signature"]],
  ["rsassa-pkcs1-v1_5", ["rsa", "signature"]], ["ecdsa", ["ecdsa", "signature"]],
  ["ecdh", ["ecdh", "key_establishment"]], ["ed25519", ["ed25519", "signature"]],
  ["x25519", ["x25519", "key_establishment"]], ["hmac", ["hmac", "mac"]],
  ["aes-cbc", ["aes", "encryption"]], ["aes-ctr", ["aes", "encryption"]], ["aes-gcm", ["aes", "encryption"]],
]);
const keyPairs = new Map([
  ["rsa", ["rsa", "unknown"]], ["rsa-pss", ["rsa", "signature"]],
  ["ed25519", ["ed25519", "signature"]], ["x25519", ["x25519", "key_establishment"]],
]);
const webOperations = new Map([
  ["digest", "digest"], ["generateKey", "key_generation"], ["encrypt", "encrypt"],
  ["decrypt", "decrypt"], ["sign", "sign"], ["verify", "verify"],
]);

function unwrap(node) {
  while (node && (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) ||
      ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node))) {
    node = node.expression;
  }
  return node;
}

function literal(node) {
  node = unwrap(node);
  return node && ts.isStringLiteral(node) ? node.text.toLowerCase() : "";
}

function option(node, name) {
  node = unwrap(node);
  if (!node || !ts.isObjectLiteralExpression(node) ||
      node.properties.some((property) => !ts.isPropertyAssignment(property) ||
        !(ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)))) {
    return undefined;
  }
  const matches = node.properties.filter((property) => property.name.text === name);
  return matches.length === 1 ? unwrap(matches[0].initializer) : undefined;
}

function bits(node) {
  if (!node || !ts.isNumericLiteral(node)) return null;
  const number = Number(node.text);
  return Number.isInteger(number) && number > 0 && number <= 16384 ? number : null;
}

function observation(name, purpose, operation, keySize = null) {
  return { algorithm: name, purpose, operation, usage: "observed_call", key_size_bits: keySize };
}

function nodeCall(name, args) {
  const first = literal(args[0]);
  switch (name) {
    case "createHash": {
      const algorithm = digestNames.get(first);
      return algorithm ? observation(algorithm, "hashing", "hash_initialization") : null;
    }
    case "createHmac":
      return observation("hmac", "mac", "mac_initialization");
    case "generateKey":
    case "generateKeySync":
      if (first === "aes") return observation("aes", "encryption", "key_generation", bits(option(args[1], "length")));
      if (first === "hmac") return observation("hmac", "mac", "key_generation");
      return null;
    case "generateKeyPair":
    case "generateKeyPairSync": {
      const key = keyPairs.get(first);
      if (!key) return null;
      return observation(...key, "key_generation", key[0] === "rsa" ? bits(option(args[1], "modulusLength")) : null);
    }
    case "createCipheriv":
    case "createDecipheriv": {
      const aes = /^aes-(128|192|256)-(?:cbc|ctr|gcm|ccm|cfb|cfb1|cfb8|ecb|ofb|ocb)$/.exec(first);
      if (aes) return observation("aes", "encryption", "cipher_initialization", Number(aes[1]));
      if (first === "chacha20" || first === "chacha20-poly1305") {
        return observation("chacha20", "encryption", "cipher_initialization");
      }
      return null;
    }
    default:
      return undefined;
  }
}

function webCall(name, args) {
  const operation = webOperations.get(name);
  if (!operation) return undefined;
  const algorithm = literal(args[0]) || literal(option(args[0], "name"));
  if (name === "digest") {
    const digest = digestNames.get(algorithm);
    return digest && digest !== "md5" ? observation(digest, "hashing", operation) : null;
  }
  const key = webAlgorithms.get(algorithm);
  if (!key) return null;
  const purposeForOperation = { encrypt: "encryption", decrypt: "encryption", sign: "signature", verify: "signature" };
  if (purposeForOperation[name] && purposeForOperation[name] !== key[1] &&
      !(key[0] === "hmac" && purposeForOperation[name] === "signature")) return null;
  const size = key[0] === "aes" ? bits(option(args[0], "length")) : key[0] === "rsa" ? bits(option(args[0], "modulusLength")) : null;
  return observation(...key, operation, size);
}

function analyze(text, format, remaining) {
  const filename = "/source." + format;
  const source = ts.createSourceFile(filename, text, ts.ScriptTarget.Latest, true, scriptKinds.get(format));
  if (source.parseDiagnostics.length) return { status: "syntax", rows: [], truncated: false, limited: false };

  // The checker only binds names in this one file. Every host operation uses memory.
  const program = ts.createProgram([filename], { noResolve: true, noLib: true, types: [], allowJs: true }, {
    getSourceFile: (name) => name === filename ? source : undefined,
    getDefaultLibFileName: () => "/unused",
    writeFile: () => {},
    getCurrentDirectory: () => "/",
    getCanonicalFileName: (name) => name,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => "\n",
    fileExists: (name) => name === filename,
    readFile: (name) => name === filename ? text : undefined,
  });
  const checker = program.getTypeChecker();
  const bindings = new Map();
  const mutations = [];
  const blocked = new Set();
  const calls = [];
  const symbol = (node) => checker.getSymbolAtLocation(node);
  const unbound = (node) => !symbol(node)?.declarations?.length;
  const moduleRoot = (node) => node && ts.isStringLiteral(node) &&
    (node.text === "node:crypto" || node.text === "crypto") ? "node" : "";

  function directRequire(node) {
    node = unwrap(node);
    return node && ts.isCallExpression(node) && ts.isIdentifier(node.expression) &&
      node.expression.text === "require" && unbound(node.expression) && node.arguments.length === 1 ?
      moduleRoot(node.arguments[0]) : "";
  }

  function bind(node, name) {
    const binding = symbol(node);
    if (binding?.declarations?.length === 1) bindings.set(binding, name);
  }

  function importBindings(node) {
    const root = moduleRoot(node.moduleSpecifier);
    const clause = node.importClause;
    if (!root || !clause || clause.isTypeOnly) return;
    if (clause.name) bind(clause.name, root);
    if (!clause.namedBindings) return;
    if (ts.isNamespaceImport(clause.namedBindings)) bind(clause.namedBindings.name, root);
    else for (const item of clause.namedBindings.elements) {
      if (!item.isTypeOnly) bind(item.name, root + "." + (item.propertyName || item.name).text);
    }
  }

  function requireBindings(node) {
    if (!(node.parent.flags & ts.NodeFlags.Const)) return;
    const root = directRequire(node.initializer);
    if (!root) return;
    if (ts.isIdentifier(node.name)) bind(node.name, root);
    else if (ts.isObjectBindingPattern(node.name)) for (const item of node.name.elements) {
      if (item.dotDotDotToken || item.initializer || !ts.isIdentifier(item.name)) continue;
      const property = item.propertyName || item.name;
      if (ts.isIdentifier(property) || ts.isStringLiteral(property)) bind(item.name, root + "." + property.text);
    }
  }

  function qualified(node) {
    node = unwrap(node);
    if (!node) return "";
    const suffix = [];
    while (ts.isPropertyAccessExpression(node)) {
      suffix.push(node.name.text);
      node = unwrap(node.expression);
    }
    let name = directRequire(node);
    if (ts.isIdentifier(node)) {
      name = bindings.get(symbol(node)) || "";
      if (unbound(node) && (node.text === "crypto" || node.text === "globalThis")) name = node.text;
    }
    return name ? [name, ...suffix.reverse()].join(".") : "";
  }

  const pending = [source];
  while (pending.length) {
    const node = pending.pop();
    if (ts.isImportDeclaration(node)) importBindings(node);
    if (ts.isVariableDeclaration(node)) requireBindings(node);
    if (ts.isCallExpression(node)) calls.push(node);
    if (ts.isBinaryExpression(node) && node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        node.operatorToken.kind <= ts.SyntaxKind.LastAssignment) mutations.push(node.left);
    if (ts.isDeleteExpression(node)) mutations.push(node.expression);
    if ((ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
        (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)) mutations.push(node.operand);
    const children = [];
    ts.forEachChild(node, (child) => { children.push(child); });
    for (let i = children.length - 1; i >= 0; i--) pending.push(children[i]);
  }

  for (let target of mutations) {
    target = unwrap(target);
    while (ts.isElementAccessExpression(target)) target = unwrap(target.expression);
    const name = qualified(target);
    if (name) blocked.add(name.split(".")[0]);
    if (name === "globalThis.crypto" || name.startsWith("globalThis.crypto.")) blocked.add("crypto");
    if (name === "crypto" || name.startsWith("crypto.")) blocked.add("globalThis");
  }

  const rows = [];
  let limited = false;
  for (const call of calls) {
    const name = qualified(call.expression);
    if (blocked.has(name.split(".")[0])) continue;
    let result;
    if (name.startsWith("node.") && !name.startsWith("node.webcrypto.") && !name.startsWith("node.subtle.")) {
      result = nodeCall(name.slice(5), call.arguments);
    } else {
      for (const prefix of ["node.webcrypto.subtle.", "node.subtle.", "crypto.subtle.", "globalThis.crypto.subtle."]) {
        if (name.startsWith(prefix)) result = webCall(name.slice(prefix.length), call.arguments);
      }
    }
    if (result === null) limited = true;
    if (!result) continue;
    if (call.arguments.some(ts.isSpreadElement)) {
      limited = true;
      continue;
    }
    if (rows.length === remaining) return { status: "ok", rows, truncated: true, limited };
    rows.push({
      ...result,
      start: source.getLineAndCharacterOfPosition(call.getStart(source)).line + 1,
      end: source.getLineAndCharacterOfPosition(call.end - 1).line + 1,
    });
  }
  return { status: "ok", rows, truncated: false, limited };
}

async function main() {
  if (process.versions.node !== "24.23.0" || ts.version !== "5.9.3") return 1;
  const lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    const { format, source, remaining } = JSON.parse(line);
    if (!scriptKinds.has(format) || !Number.isInteger(remaining) || remaining < 0 || remaining > 4096 ||
        typeof source !== "string" || source.length > Math.ceil((1 << 20) / 3) * 4) return 1;
    const data = Buffer.from(source, "base64");
    if (data.length > 1 << 20) return 1;
    let response;
    try {
      response = analyze(data.toString("utf8"), format, remaining);
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      response = { status: "limit", rows: [], truncated: false, limited: false };
    }
    process.stdout.write(JSON.stringify(response) + "\n");
  }
  return 0;
}

main().then((code) => { process.exitCode = code; });
