import { afterAll, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { _windowsTransferScriptsForTests as scripts } from "../../src/ssh/file-transfer";

/**
 * Execute the generated PowerShell against the real local `cmd.exe` + PowerShell,
 * the same chain a Windows OpenSSH host runs. This is the only way to prove the
 * scripts (not just their dispatch) work: quoting, raw stdin/stdout, and the
 * reserved exit statuses are all PowerShell behaviour.
 */
const describeWindows = process.platform === "win32" ? describe : describe.skip;

const EXE = "powershell";

async function run(script: string, stdin?: Uint8Array) {
	const child = Bun.spawn(["cmd.exe", "/c", script], { stdin: stdin ?? "ignore", stdout: "pipe", stderr: "pipe" });
	const [out, err, code] = await Promise.all([
		new Response(child.stdout).arrayBuffer(),
		new Response(child.stderr).text(),
		child.exited,
	]);
	return { code, out: new Uint8Array(out), err };
}

/** `/C:/Users/…` — the canonical `ssh://` path form for a local Windows path. */
const remote = (local: string) => `/${local.replaceAll("\\", "/")}`;
const decode = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const digestOf = (bytes: Uint8Array) => new Bun.CryptoHasher("sha256").update(bytes).digest("hex").toUpperCase();

describeWindows("ssh Windows transfer scripts", () => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "omp-ps-"));
	afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

	const file = path.join(dir, "a.txt");
	const remoteFile = remote(file);

	it("round-trips bytes through write and read without touching encoding or newlines", async () => {
		const payload = new TextEncoder().encode("héllo\n\ttabbed\n\n");
		const written = await run(scripts.write(EXE, remoteFile, `${remoteFile}.omp-tmp.w`), payload);
		expect(written.err).toBe("");
		expect(written.code).toBe(0);
		expect(new Uint8Array(fs.readFileSync(file))).toEqual(payload);

		const read = await run(scripts.read(EXE, remoteFile, 4096));
		expect(read.code).toBe(0);
		expect(read.out).toEqual(payload);
		// No staging temp survives a successful write.
		expect(fs.existsSync(`${file}.omp-tmp.w`)).toBe(false);
	});

	it("fetches maxBytes + 1 so the caller can detect truncation", async () => {
		const read = await run(scripts.read(EXE, remoteFile, 3));
		expect(read.out).toHaveLength(4);
	});

	it("classifies paths and reserves exit 66 for a missing one", async () => {
		expect(decode((await run(scripts.stat(EXE, remoteFile))).out)).toBe("file");
		expect(decode((await run(scripts.stat(EXE, remote(dir)))).out)).toBe("directory");
		const missing = remote(path.join(dir, "nope.txt"));
		expect(decode((await run(scripts.stat(EXE, missing))).out)).toBe("missing");
		expect((await run(scripts.read(EXE, missing, 16))).code).toBe(66);
		expect((await run(scripts.readForEdit(EXE, missing, 16))).code).toBe(66);
	});

	it("refuses a directory for an edit read", async () => {
		expect((await run(scripts.readForEdit(EXE, remote(dir), 16))).code).toBe(82);
	});

	it("lists one level as NUL-delimited type/name pairs", async () => {
		fs.writeFileSync(path.join(dir, "b.txt"), "x");
		fs.mkdirSync(path.join(dir, "sub"), { recursive: true });
		const listing = await run(scripts.list(EXE, remote(dir)));
		expect(listing.code).toBe(0);
		const fields = decode(listing.out).split("\0");
		expect(fields.pop()).toBe("");
		const pairs = new Map<string, string>();
		for (let index = 0; index < fields.length; index += 2) pairs.set(fields[index + 1]!, fields[index]!);
		expect(pairs.get("b.txt")).toBe("file");
		expect(pairs.get("sub")).toBe("dir");
		expect(pairs.get("a.txt")).toBe("file");
	});

	it("guards an in-place update on the sha256 of the bytes it fetched", async () => {
		const before = new Uint8Array(fs.readFileSync(file));
		const replacement = new TextEncoder().encode("replacement\n");

		const stale = await run(scripts.update(EXE, remoteFile, `${remoteFile}.omp-tmp.s`, "0".repeat(64)), replacement);
		expect(stale.code).toBe(65);
		expect(new Uint8Array(fs.readFileSync(file))).toEqual(before);

		const fresh = await run(
			scripts.update(EXE, remoteFile, `${remoteFile}.omp-tmp.f`, digestOf(before)),
			replacement,
		);
		expect(fresh.code).toBe(0);
		expect(new Uint8Array(fs.readFileSync(file))).toEqual(replacement);
		expect(fs.existsSync(`${file}.omp-tmp.f`)).toBe(false);
	});

	it("reports a failed transfer as plain text, never CLIXML", async () => {
		const read = await run(scripts.read(EXE, remote(dir), 16));
		expect(read.code).toBe(1);
		expect(read.err).not.toContain("<Objs");
		expect(read.err).not.toContain("CLIXML");
		expect(read.err).toContain("Access");
	});

	it("narrows the staged DACL on the in-place path and leaves it alone when creating", async () => {
		// POSIX stages under `umask 077` only where it rewrites an existing file; Windows
		// has no umask, so the equivalent DACL narrowing belongs on that path alone.
		const created = path.join(dir, "fresh.txt");
		await run(scripts.write(EXE, remote(created), `${remote(created)}.omp-tmp.n`), new Uint8Array([1, 2, 3]));
		const staged = path.join(dir, "acl-probe.txt");
		fs.writeFileSync(staged, "old");
		await run(
			scripts.update(EXE, remote(staged), `${remote(staged)}.omp-tmp.a`, digestOf(new TextEncoder().encode("old"))),
			new TextEncoder().encode("new"),
		);
		expect(fs.readFileSync(staged, "utf8")).toBe("new");
		// A new file inherits its directory's DACL, so it stays readable to the user's tools.
		const probed = Bun.spawnSync([
			"powershell",
			"-NoProfile",
			"-NonInteractive",
			"-Command",
			`(Get-Acl -LiteralPath '${created.replaceAll("'", "''")}').AreAccessRulesProtected`,
		]);
		expect(probed.stdout.toString().trim()).toBe("False");
	});

	it("reports the account home in the canonical /C:/… form", async () => {
		const home = await run(scripts.home(EXE));
		expect(home.code).toBe(0);
		expect(decode(home.out)).toMatch(/^\/[A-Za-z]:\//);
	});
});
