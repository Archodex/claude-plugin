// One synthetic request over Bun's real node:tls/BoringSSL path.
// Print proof labels only; never print the request or response.
const fs = require("node:fs");
const tls = require("node:tls");

const [portText, caPath, mode] = process.argv.slice(2);
const port = Number(portText);
if (!Number.isInteger(port) || port < 1 || port > 65535 || !caPath ||
    !["deny", "allow"].includes(mode)) {
  process.exit(64);
}

const host = "api.anthropic.com";
const caDer = fs.readFileSync(caPath);
const caPem = "-----BEGIN CERTIFICATE-----\n" +
  caDer.toString("base64").match(/.{1,64}/g).join("\n") +
  "\n-----END CERTIFICATE-----\n";
const body = '{"model":"fixture","max_tokens":16,"messages":[{"role":"user","content":"ARCHODEX_TLS_REQUEST_SENTINEL"}]}';
const request = "POST /v1/messages HTTP/1.1\r\nHost: " + host +
  "\r\nX-Api-Key: sk-ant-synthetic-loopback-only\r\nContent-Type: application/json\r\nContent-Length: " +
  Buffer.byteLength(body) + "\r\nConnection: close\r\n\r\n" + body;

let verifiedPeer = false;
let finished = false;
let response = "";
const stream = tls.connect({
  host: "127.0.0.1", port, servername: host,
  ca: caPem, rejectUnauthorized: true,
});
function finish(success) {
  if (finished) return;
  finished = true;
  stream.destroy();
  process.exitCode = success ? 0 : 1;
}
stream.setTimeout(20000, () => {
  console.log("tls_timeout");
  finish(false);
});
stream.on("secureConnect", () => {
  if (stream.authorized !== true) return finish(false);
  verifiedPeer = true;
  console.log("verified_peer");
  stream.write(request);
});
stream.on("data", chunk => {
  response += chunk.toString("utf8");
  if (response.length > 4096) finish(false);
});
stream.on("end", () => {
  const valid = mode === "allow" && verifiedPeer &&
    /^HTTP\/1\.[01] 200\b/.test(response) &&
    response.includes("ARCHODEX_TLS_RESPONSE_SENTINEL");
  if (valid) console.log("response_verified");
  finish(valid);
});
stream.on("error", error => {
  console.log("tls_error=" + String(error.code || "unknown"));
  finish(false);
});
stream.on("close", () => {
  if (!finished && !verifiedPeer) console.log("tls_closed_before_peer");
  finish(false);
});
