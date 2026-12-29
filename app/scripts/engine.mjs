import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const out = join(root, "app", "src-tauri", "binaries");
const name = "the-net-engine";
const x86 = {
  GGML_SSE42: "ON",
  GGML_AVX: "ON",
  GGML_AVX2: "ON",
  GGML_BMI2: "ON",
  GGML_FMA: "ON",
  GGML_F16C: "ON",
};

function run(program, args, env = {}) {
  execFileSync(program, args, {
    cwd: root,
    stdio: "inherit",
    env: { ...process.env, CARGO_PROFILE_RELEASE_STRIP: "symbols", ...env },
  });
}

const host = execFileSync("rustc", ["-vV"], { cwd: root, encoding: "utf8" }).match(
  /^host: (.+)$/m,
)[1];

function build(target) {
  const exe = target.includes("windows") ? ".exe" : "";
  const cross = target !== host;
  const args = ["build", "--release", "--locked", "-p", "net-engine"];
  if (cross) {
    args.push("--target", target);
  }
  run("cargo", args, target.startsWith("x86_64") ? x86 : {});
  const built = join(root, "target", ...(cross ? [target] : []), "release", name + exe);
  const placed = join(out, `${name}-${target}${exe}`);
  copyFileSync(built, placed);
  return placed;
}

mkdirSync(out, { recursive: true });
const wanted = process.argv[2] ?? host;
if (wanted === "universal-apple-darwin") {
  const parts = ["aarch64-apple-darwin", "x86_64-apple-darwin"].map(build);
  run("lipo", ["-create", "-output", join(out, `${name}-${wanted}`), ...parts]);
} else {
  build(wanted);
}
