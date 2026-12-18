// Независимая сверка двух известных контрольных текстов без извлечения на диск.
const fs = require("node:fs");
const crypto = require("node:crypto");
const zlib = require("node:zlib");
const assert = require("node:assert/strict");
const path = require("node:path");
const root = path.join(__dirname, "../tests/data/rarfile");
const digest = data => crypto.createHash("sha256").update(data).digest("hex");
async function run() {
  const name = "rar3-solid.rar";
  const bytes = fs.readFileSync(path.join(root, name));
  const source = fs.readFileSync(path.join(root, "SOURCE.txt"), "utf8");
  assert(source.includes(digest(bytes) + "  " + name));
  const {createExtractorFromData} = require("../.work/archive10/unrar/index.js");
  const reader = await createExtractorFromData({data: Uint8Array.from(bytes).buffer});
  const rows = [...reader.extract().files].map(({fileHeader, extraction}) => ({
    name: fileHeader.name, size: extraction.length, crc32: zlib.crc32(extraction),
    sha256: digest(extraction)
  }));
  assert.deepEqual(rows.map(row => row.name), ["stest1.txt", "stest2.txt"]);
  assert(rows.every(row => row.size === 2048 && row.crc32 === 3317163682));
  console.log(JSON.stringify({name, source: digest(bytes), rows}, null, 2));
}
run().catch(error => {console.error(error); process.exitCode = 1;});
