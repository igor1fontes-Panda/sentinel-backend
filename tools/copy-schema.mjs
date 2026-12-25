// Copies the SQL schema files into dist so the compiled migrate step finds them.
import fs from "node:fs";
import path from "node:path";

const target = path.resolve("dist/db");
fs.mkdirSync(target, { recursive: true });
for (const file of ["schema.sql", "schema.sqlite.sql"]) {
  const from = path.resolve("src/db", file);
  fs.copyFileSync(from, path.join(target, file));
  console.log(`copied src/db/${file} -> dist/db/${file}`);
}
